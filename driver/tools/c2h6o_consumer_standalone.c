/* Standalone Win64 consumer for C2H6OEventPort.
 * No MSVC runtime dependency: links fltlib.dll dynamically and uses msvcrt.
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include "../c2h6o_event.h"

typedef HANDLE HFILTER_PORT;
typedef struct _FILTER_MESSAGE_HEADER {
    ULONG ReplyLength;
    ULONG64 MessageId;
} FILTER_MESSAGE_HEADER, *PFILTER_MESSAGE_HEADER;

typedef HRESULT (WINAPI *PFN_FilterConnectCommunicationPort)(
    LPCWSTR lpPortName, DWORD dwOptions, LPCVOID lpContext,
    WORD wSizeOfContext, LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    HFILTER_PORT *hPort);
typedef HRESULT (WINAPI *PFN_FilterGetMessage)(
    HFILTER_PORT hPort, PFILTER_MESSAGE_HEADER lpMessageBuffer,
    DWORD dwMessageBufferSize, LPOVERLAPPED lpOverlapped);

int main(void) {
    HMODULE fltlib = LoadLibraryW(L"fltlib.dll");
    if (!fltlib) {
        printf("load fltlib failed: %lu\n", GetLastError());
        return 1;
    }
    PFN_FilterConnectCommunicationPort connect_fn =
        (PFN_FilterConnectCommunicationPort)GetProcAddress(fltlib, "FilterConnectCommunicationPort");
    PFN_FilterGetMessage get_fn =
        (PFN_FilterGetMessage)GetProcAddress(fltlib, "FilterGetMessage");
    if (!connect_fn || !get_fn) {
        printf("resolve fltlib exports failed\n");
        return 2;
    }

    HFILTER_PORT port = NULL;
    HRESULT hr = connect_fn(L"\\C2H6OEventPort", 0, NULL, 0, NULL, &port);
    if (FAILED(hr)) {
        printf("connect port=\\C2H6OEventPort failed hr=0x%08lx\n", (unsigned long)hr);
        return 3;
    }
    printf("connected port=\\C2H6OEventPort\n");
    fflush(stdout);

    unsigned char buffer[sizeof(FILTER_MESSAGE_HEADER) + sizeof(C2H6OEvent)] = {0};
    for (;;) {
        PFILTER_MESSAGE_HEADER header = (PFILTER_MESSAGE_HEADER)buffer;
        hr = get_fn(port, header, (DWORD)sizeof(buffer), NULL);
        if (FAILED(hr)) {
            printf("FilterGetMessage failed hr=0x%08lx\n", (unsigned long)hr);
            break;
        }
        C2H6OEvent *ev = (C2H6OEvent *)(header + 1);
        if (ev->magic != C2H6O_EVENT_MAGIC || ev->size_bytes != C2H6O_EVENT_SIZE) {
            printf("bad event magic=0x%08lx size=%u\n", (unsigned long)ev->magic, ev->size_bytes);
            fflush(stdout);
            continue;
        }
        printf("event seq=%llu kind=%lu flags=0x%08lx pid=%lu subject=%s object=%s\n",
               (unsigned long long)ev->seq, (unsigned long)ev->kind,
               (unsigned long)ev->flags, (unsigned long)ev->pid,
               ev->subject, ev->object);
        fflush(stdout);
    }

    CloseHandle(port);
    return 0;
}
