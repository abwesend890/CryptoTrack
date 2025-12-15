UUID := $(shell cat /proc/sys/kernel/random/uuid)
MAKEFILE_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
TMP_PATH := /tmp/specmon-event-log-$(UUID)
TARGET_PATH := $(MAKEFILE_DIR)rewrite_tls13.out

# this prepends the setup event to rewrite_tls13.out (can create duplicate setup events)
prepend: 	
	cat $(MAKEFILE_DIR)setup_event.txt $(MAKEFILE_DIR)rewrite_tls13.out > $(TMP_PATH) && mv $(TMP_PATH) $(TARGET_PATH)
