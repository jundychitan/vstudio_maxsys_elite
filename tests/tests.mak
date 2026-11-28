CC := gcc
CONFIG ?= Debug
PROJECT_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
PROGRAM := $(PROJECT_ROOT)/$(CONFIG)/maxsys_elite
TEST_OUTPUT := $(PROJECT_ROOT)/tests/build/regression
LIB_NAMES := data_output maxcom_client maxcom_link maxcom_loadprofile transport runtime_config
LIB_SOURCES := $(addprefix $(PROJECT_ROOT)/,$(addsuffix .c,$(LIB_NAMES)))

.PHONY: test
test: $(TEST_OUTPUT)
	$(CC) -Wall -Wextra -Werror -fsyntax-only "$(PROJECT_ROOT)/runtime_config.c"
	MAXSYS_ELITE_CONFIG=/nonexistent/maxsys-test.cfg "$(PROGRAM)" -T
	"$(TEST_OUTPUT)"

$(TEST_OUTPUT): $(PROJECT_ROOT)/tests/regression.c $(LIB_SOURCES) $(wildcard $(PROJECT_ROOT)/*.h)
	mkdir -p "$(dir $@)"
	$(CC) -O0 -g -Werror -I"$(PROJECT_ROOT)" "$(PROJECT_ROOT)/tests/regression.c" $(LIB_SOURCES) -lconfig -o "$@"
