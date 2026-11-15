# c2h6o/engine/Makefile — Linux 侧用户态引擎
# 产物：build/c2h6o-engine（离线分析）+ build/c2h6o-consumer（事件通道消费端）
# -I../driver：定长事件 POD 的唯一 ABI 定义在 driver/c2h6o_event.h，与内核端共用。

CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic -Iinclude -I../driver -MMD -MP
LDFLAGS  ?=
OUT      ?= build

CORE_SRCS := src/features.cpp src/score.cpp src/chain.cpp src/event_codec.cpp src/channel_unix.cpp
CORE_OBJS := $(patsubst src/%.cpp,$(OUT)/%.o,$(CORE_SRCS)) \
             $(OUT)/c2h6o_sha256.o \
             $(OUT)/c2h6o_port_client_linux.o
ENGINE_MAIN_OBJ := $(OUT)/main.o
CONSUMER_MAIN_OBJ := $(OUT)/consumer_main.o

ENGINE_BIN := $(OUT)/c2h6o-engine
CONSUMER_BIN := $(OUT)/c2h6o-consumer

.PHONY: all clean

all: $(ENGINE_BIN) $(CONSUMER_BIN)

$(ENGINE_BIN): $(CORE_OBJS) $(ENGINE_MAIN_OBJ)
	@mkdir -p $(OUT)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

$(CONSUMER_BIN): $(CORE_OBJS) $(CONSUMER_MAIN_OBJ)
	@mkdir -p $(OUT)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

$(OUT)/%.o: src/%.cpp
	@mkdir -p $(OUT)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# 协议 v2 的 SHA-256 实现是 C（内核/用户态共用），用 C 编译器编
$(OUT)/c2h6o_sha256.o: ../driver/c2h6o_sha256.c
	@mkdir -p $(OUT)
	$(CC) -std=c11 -O2 -Wall -Wextra -Wpedantic -I../driver -MMD -MP -c $< -o $@

# 端口客户端（Linux 实现）：fltport: 通道用它连"内核端口"模拟
$(OUT)/c2h6o_port_client_linux.o: ../driver/c2h6o_port_client_linux.c
	@mkdir -p $(OUT)
	$(CC) -std=c11 -O2 -Wall -Wextra -Wpedantic -I../driver -MMD -MP -c $< -o $@

# 头文件依赖：改 event.hpp / chain.hpp 等必须触发重编，否则跨 TU 的 POD 布局会错配
-include $(CORE_OBJS:.o=.d) $(ENGINE_MAIN_OBJ:.o=.d) $(CONSUMER_MAIN_OBJ:.o=.d)

clean:
	rm -rf $(OUT)
