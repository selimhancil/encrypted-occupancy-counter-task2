# Task 2 - PC build. Works on macOS (clang) and Linux (g++).
#   make demo   -> build and run the TX+RX demo
#   make test   -> build and run all tests
#   make check  -> tests + demo + strict C++03 build + LPC1768 compile check

CXX ?= c++
CXXFLAGS ?= -O2
WARN = -Wall -Wextra -Werror
INC = -Iinclude -Itest_support
CORE = src/protocol.cpp src/transmitter.cpp src/receiver.cpp src/runner.cpp
FAKE = test_support/fake_ae.cpp
HDRS = $(wildcard include/task2/*.h) $(wildcard test_support/*.h)

all: build/test_task2 build/demo

build:
	mkdir -p build

build/test_task2: $(CORE) $(FAKE) tests/test_task2.cpp $(HDRS) | build
	$(CXX) -std=c++11 $(CXXFLAGS) $(WARN) $(INC) $(CORE) $(FAKE) tests/test_task2.cpp -o $@

build/demo: $(CORE) $(FAKE) demo/demo_main.cpp $(HDRS) | build
	$(CXX) -std=c++11 $(CXXFLAGS) $(WARN) $(INC) $(CORE) $(FAKE) demo/demo_main.cpp -o $@

test: build/test_task2
	./build/test_task2

demo: build/demo
	./build/demo

# Board code must not need C++11, heap or exceptions: check with old C++03.
strict: | build
	@for f in $(CORE) $(FAKE); do \
	  $(CXX) -std=c++03 -pedantic -Wno-long-long -fno-exceptions -fno-rtti $(WARN) $(INC) -c $$f -o build/strict.o || exit 1; \
	done
	@echo "strict C++03 build: OK"

# Compile mbed/main.cpp for both roles against stub headers (no hardware needed).
mbed-check: | build
	@for role in 1 0; do \
	  $(CXX) -std=c++03 -fsyntax-only $(INC) -Itools/mbed_stub -Imbed -DTASK2_ROLE_TRANSMITTER=$$role mbed/main.cpp || exit 1; \
	  $(CXX) -std=c++03 -fsyntax-only -w $(INC) -Itools/mbed_stub -Imbed -DTASK2_ROLE_TRANSMITTER=$$role -DTASK2_USE_FAKE_AE_FOR_BRINGUP mbed/main.cpp || exit 1; \
	done
	@echo "LPC1768 main.cpp compile check (TX and RX roles): OK"

check: test demo strict mbed-check

clean:
	rm -rf build

.PHONY: all test demo strict mbed-check check clean
