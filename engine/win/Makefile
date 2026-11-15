# c2h6o/engine/win/Makefile — Windows 用户态 exe 交叉编译
# 工具链：x86_64-w64-mingw32-g++ (GCC 10.3-win32, mingw-w64 8.0.0)
# 产物：static PE32+ x86-64，仅依赖 KERNEL32.dll + msvcrt.dll
#
# 三个目标：
#   hello.exe             最小链路验证
#   c2h6o-engine-win.exe  离线分析（读 JSONL）
#   c2h6o-consumer-win.exe 事件通道消费端（命名管道服务端）

CXX      := x86_64-w64-mingw32-g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -I../include -I../../driver -MMD -MP
LDFLAGS  := -static
OUT      := build

CORE_SRCS := ../src/features.cpp ../src/score.cpp ../src/chain.cpp ../src/event_codec.cpp
CORE_OBJS := $(patsubst ../src/%.cpp,$(OUT)/%.o,$(CORE_SRCS)) \
             $(OUT)/c2h6o_sha256.o

TARGETS := $(OUT)/hello.exe $(OUT)/c2h6o-engine-win.exe $(OUT)/c2h6o-consumer-win.exe

.PHONY: all clean

all: $(TARGETS)

# 最小链路验证目标
$(OUT)/hello.exe: hello.cpp
	@mkdir -p $(OUT)
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)

# 真实产品入口（与 Linux 侧共用引擎源码）
$(OUT)/c2h6o-engine-win.exe: $(CORE_OBJS) $(OUT)/main_win.o
	@mkdir -p $(OUT)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

# 事件通道消费端（Windows 侧用命名管道；Linux 侧同源码用 unix socket）
$(OUT)/c2h6o-consumer-win.exe: $(CORE_OBJS) $(OUT)/channel_win.o $(OUT)/consumer_main.o
	@mkdir -p $(OUT)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

$(OUT)/%.o: ../src/%.cpp
	@mkdir -p $(OUT)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(OUT)/%.o: %.cpp
	@mkdir -p $(OUT)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(OUT)/c2h6o_sha256.o: ../../driver/c2h6o_sha256.c
	@mkdir -p $(OUT)
	x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -I../../driver -MMD -MP -c $< -o $@

# 头文件依赖（同上：POD 布局改动必须全量重编）
-include $(CORE_OBJS:.o=.d) $(OUT)/main_win.d $(OUT)/channel_win.d $(OUT)/consumer_main.d

clean:
	rm -rf $(OUT)
