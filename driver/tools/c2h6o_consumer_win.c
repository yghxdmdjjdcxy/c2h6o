/* c2h6o/driver/tools/c2h6o_consumer_win.c
 * Minimal Windows user-mode consumer for the observation-only minifilter.
 *
 * Build with MSVC (fltlib.lib), not mingw:
 *   cl /EHsc /I.. c2h6o_consumer_win.c /link fltlib.lib
 *
 * It connects to \C2H6OEventPort, validates the fixed v2 record envelope, and
 * prints one line per event. No scoring, no blocking, no writes to the driver.
 */

#include <windows.h>
#include <fltuser.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "c2h6o_event.h"

typedef struct {
    FILTER_MESSAGE_HEADER header;
    C2H6OEvent event;
} C2H6O_MESSAGE;

static const char* kind_name(unsigned kind) {
    switch (kind) {
        case C2H6O_KIND_PROCESS_START: return "process_start";
        case C2H6O_KIND_PROCESS_EXIT: return "process_exit";
        case C2H6O_KIND_FILE_WRITE: return "file_write";
        case C2H6O_KIND_FILE_DELETE: return "file_delete";
        case C2H6O_KIND_REGISTRY_WRITE: return "registry_write";
        case C2H6O_KIND_NETWORK_CONNECT: return "network_connect";
        case C2H6O_KIND_IMAGE_LOAD: return "image_load";
        case C2H6O_KIND_PRIVILEGE_CHANGE: return "privilege_change";
        case C2H6O_KIND_SERVICE_INSTALL: return "service_install";
        default: return "unknown";
    }
}

static int fail(const char* what, HRESULT hr) {
    fprintf(stderr, "%s failed: HRESULT=0x%08lx\n", what, (unsigned long)hr);
    return 2;
}

int wmain(int argc, wchar_t** argv) {
    const wchar_t* port_name = L"\\C2H6OEventPort";
    HANDLE port = INVALID_HANDLE_VALUE;
    C2H6O_MESSAGE message;
    unsigned long long count = 0;

    if (argc > 1) {
        port_name = argv[1];
    }

    HRESULT hr = FilterConnectCommunicationPort(port_name, 0, NULL, 0, NULL, &port);
    if (hr != S_OK) {
        return fail("FilterConnectCommunicationPort", hr);
    }

    printf("connected port=%ls\n", port_name);
    fflush(stdout);

    for (;;) {
        memset(&message, 0, sizeof(message));
        hr = FilterGetMessage(port, &message.header, sizeof(message), NULL);
        if (hr != S_OK) {
            if (hr == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) ||
                hr == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE)) {
                printf("port disconnected after %llu events\n", count);
                break;
            }
            CloseHandle(port);
            return fail("FilterGetMessage", hr);
        }

        if (message.header.ReplyLength < sizeof(FILTER_MESSAGE_HEADER) + sizeof(C2H6OEvent)) {
            fprintf(stderr, "short message: ReplyLength=%lu expected=%llu\n",
                    (unsigned long)message.header.ReplyLength,
                    (unsigned long long)(sizeof(FILTER_MESSAGE_HEADER) + sizeof(C2H6OEvent)));
            continue;
        }

        C2H6OEvent* ev = &message.event;
        if (ev->magic != C2H6O_EVENT_MAGIC ||
            ev->version != C2H6O_EVENT_VERSION ||
            ev->size_bytes != C2H6O_EVENT_SIZE) {
            fprintf(stderr, "bad record envelope magic=0x%08x version=%u size=%u\n",
                    ev->magic, ev->version, ev->size_bytes);
            continue;
        }

        ++count;
        printf("%llu seq=%llu kind=%s(%u) flags=0x%08x pid=%lu subject=%s object=%s\n",
               count,
               (unsigned long long)ev->seq,
               kind_name(ev->kind), ev->kind,
               ev->flags,
               (unsigned long)ev->pid,
               ev->subject,
               ev->object);
        fflush(stdout);
    }

    CloseHandle(port);
    return 0;
}
