# c2h6o/Makefile — 顶层便捷入口
# 注意：driver 目标**刻意不存在**。驱动只能在 Windows + WDK 构建，见 driver/build-windows.md。

.PHONY: all engine engine-win test clean help

all: engine engine-win

engine:
	$(MAKE) -C engine all

engine-win:
	$(MAKE) -C engine/win all

# 用户态测试：判定回归 + 事件通道端到端 + 协议布局 + SHA-256 + fltport 适配器
test: engine
	@echo "--- 1) 攻击链判定回归 --"
	python3 tests/run_regression.py
	@echo "--- 2) 事件通道端到端（含 v1/v2 与 hash 用例）--"
	python3 tests/event_pipeline_test.py
	@echo "--- 2b) v1 smoke（仅解码，不做链判定）--"
	python3 tests/v1_smoke_test.py
	@echo "--- 3) 协议布局断言（912 字节）--"
	gcc -std=c11 -Idriver tests/event_layout_test.c -o /tmp/c2h6o-event-layout-test
	/tmp/c2h6o-event-layout-test
	@echo "--- 3b) 编解码 hash 路径（C++）--"
	g++ -std=c++17 -Iengine/include -Idriver tests/codec_hash_test.cpp \
	    engine/build/event_codec.o engine/build/c2h6o_sha256.o -o /tmp/c2h6o-codec-hash-test
	/tmp/c2h6o-codec-hash-test
	@echo "--- 4) SHA-256 已知向量 --"
	gcc -std=c11 -Idriver tests/sha256_test.c driver/c2h6o_sha256.c -o /tmp/c2h6o-sha256-test
	/tmp/c2h6o-sha256-test
	@echo "--- 5) fltport 适配器端到端 --"
	bash tests/fltport_e2e_test.sh
	@echo "--- 5b) fltport 超时策略 A（5s 超时 + 探测存活）--"
	python3 tests/fltport_timeout_test.py

clean:
	$(MAKE) -C engine clean
	$(MAKE) -C engine/win clean

help:
	@echo "make engine      -> Linux 用户态分析引擎"
	@echo "make engine-win  -> Windows x64 交叉编译产物"
	@echo "make test        -> 判定回归 + 通道端到端 + v1 smoke + 布局 + SHA + fltport"
	@echo "make clean       -> 清理 build 目录"
	@echo ""
	@echo "driver/ 不在本 Makefile 中：必须用 Windows + VS/WDK 构建。"
