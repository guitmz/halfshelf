CC := gcc
FASM := fasm
LOADER := halfshelf
HLOADER := headshelf

# Everything generated lives under the repo, never in a shared /tmp where
# another local user could plant files or symlinks with the same names
BUILD := build
STRIP := $(BUILD)/strip_headers

TEST_DIR := tests
SHELF_TEST := $(BUILD)/halfshelf_test
SHELF_TLS_ARGV := $(BUILD)/halfshelf_tls_argv
SHELF_NOLIBC := $(BUILD)/halfshelf_nolibc

COMMON_CFLAGS := -Wall -Wextra -fno-asynchronous-unwind-tables -fno-unwind-tables
SHELF_LDFLAGS := -static-pie -Wl,--no-eh-frame-hdr -Wl,-T,$(TEST_DIR)/static-pie.ld
NOLIBC_CFLAGS := -fPIE -ffreestanding -fno-stack-protector -nostdlib

LOADER_INCS := utils.inc loader/reloc.inc loader/stack.inc loader/common.inc loader/rwdata.inc loader/rodata.inc

.PHONY: all clean inspect run corrupt-tests

define run_expect
	@./$(LOADER) $(1); \
	status=$$?; \
	if [ $$status -ne $(2) ]; then \
		echo "FAIL: ./$(LOADER) $(1) exited $$status, expected $(2)"; \
		exit 1; \
	fi
endef

define run_headless_expect
	@./$(HLOADER) $(1) $(2) $(3); \
	status=$$?; \
	if [ $$status -ne $(4) ]; then \
		echo "FAIL: ./$(HLOADER) $(1) $(2) $(3) exited $$status, expected $(4)"; \
		exit 1; \
	fi
endef

define run_memfd_expect
	@cat $(1) | ./$(HLOADER) --memfd $(2) $(3); \
	status=$$?; \
	if [ $$status -ne $(4) ]; then \
		echo "FAIL: cat $(1) | ./$(HLOADER) --memfd $(2) $(3) exited $$status, expected $(4)"; \
		exit 1; \
	fi
endef

all: $(LOADER) $(HLOADER) $(STRIP)

$(BUILD):
	mkdir -p $@

$(LOADER): halfshelf.asm loader/validate.inc $(LOADER_INCS)
	$(FASM) halfshelf.asm
	chmod +x $(LOADER)

$(HLOADER): headshelf.asm $(LOADER_INCS)
	$(FASM) headshelf.asm
	chmod +x $(HLOADER)

$(STRIP): strip_headers/strip_headers.asm utils.inc | $(BUILD)
	$(FASM) strip_headers/strip_headers.asm $@
	chmod +x $@

$(SHELF_TEST): $(TEST_DIR)/test.c $(TEST_DIR)/static-pie.ld | $(BUILD)
	$(CC) $(COMMON_CFLAGS) $(SHELF_LDFLAGS) -o $@ $<

$(SHELF_TLS_ARGV): $(TEST_DIR)/test_argv_tls.c $(TEST_DIR)/static-pie.ld | $(BUILD)
	$(CC) $(COMMON_CFLAGS) $(SHELF_LDFLAGS) -o $@ $<

$(SHELF_NOLIBC): $(TEST_DIR)/test_nolibc.c $(TEST_DIR)/static-pie.ld | $(BUILD)
	$(CC) $(COMMON_CFLAGS) $(NOLIBC_CFLAGS) $(SHELF_LDFLAGS) -o $@ $<

# Both metadata formats come with the same stripped payload next to them
$(BUILD)/%.meta: $(BUILD)/% $(STRIP)
	$(STRIP) $< $(BUILD)/$*.payload $@

$(BUILD)/%.binmeta: $(BUILD)/% $(STRIP)
	$(STRIP) --headless-bin $< $(BUILD)/$*.payload $@

inspect: $(SHELF_TEST) $(SHELF_TLS_ARGV) $(SHELF_NOLIBC)
	for f in $^; do \
		file $$f; readelf -h $$f; readelf -l $$f; readelf -d $$f || true; echo; \
	done

run: all $(SHELF_TEST).meta $(SHELF_TLS_ARGV).meta $(SHELF_TEST).binmeta $(SHELF_TLS_ARGV).binmeta $(SHELF_NOLIBC).binmeta
	$(call run_expect,$(SHELF_TEST),7)
	$(call run_expect,$(SHELF_TLS_ARGV) alpha beta,7)
	$(call run_expect,$(SHELF_NOLIBC),7)
	$(call run_headless_expect,$(SHELF_TEST).payload,$(SHELF_TEST).meta,,7)
	$(call run_headless_expect,$(SHELF_TLS_ARGV).payload,$(SHELF_TLS_ARGV).meta,alpha beta,7)
	$(call run_headless_expect,$(SHELF_TEST).payload,$(SHELF_TEST).binmeta,,7)
	$(call run_headless_expect,$(SHELF_TLS_ARGV).payload,$(SHELF_TLS_ARGV).binmeta,alpha beta,7)
	$(call run_headless_expect,$(SHELF_NOLIBC).payload,$(SHELF_NOLIBC).binmeta,,7)
	$(call run_memfd_expect,$(SHELF_TEST).payload,$(SHELF_TEST).binmeta,,7)
	$(call run_memfd_expect,$(SHELF_TLS_ARGV).payload,$(SHELF_TLS_ARGV).binmeta,alpha beta,7)

# Each case must be refused with exit status 1 and the message for that fault.
# A crash exits with a signal status, so it fails the check
define expect_refused
	@$(1) >$(BUILD)/corrupt.out 2>$(BUILD)/corrupt.err; \
	status=$$?; \
	if [ $$status -ne 1 ] || ! grep -q "$(2)" $(BUILD)/corrupt.err; then \
		echo "FAIL $(1) exited $$status, expected status 1 and the message $(2)"; \
		exit 1; \
	fi
endef

# Copy file 1 to build/2 and write the bytes 3 at offset 4
define patch
	@cp $(1) $(BUILD)/$(2)
	@printf '$(3)' | dd of=$(BUILD)/$(2) bs=1 seek=$(4) conv=notrunc 2>/dev/null
endef

BAD_META := missing fields
BAD_ADDRESS := does not fit the loaded image

corrupt-tests: all $(SHELF_TEST) $(SHELF_TEST).meta $(SHELF_TEST).binmeta
	@cp $(SHELF_TEST).binmeta $(BUILD)/bad_truncated
	@truncate -s -1 $(BUILD)/bad_truncated
	$(call expect_refused,./$(HLOADER) $(SHELF_TEST).payload $(BUILD)/bad_truncated,$(BAD_META))
	$(call patch,$(SHELF_TEST).binmeta,bad_magic,X,0)
	$(call expect_refused,./$(HLOADER) $(SHELF_TEST).payload $(BUILD)/bad_magic,$(BAD_META))
	@cp $(SHELF_TEST).binmeta $(BUILD)/bad_trailing
	@printf 'X' >> $(BUILD)/bad_trailing
	$(call expect_refused,./$(HLOADER) $(SHELF_TEST).payload $(BUILD)/bad_trailing,$(BAD_META))
	@cp $(SHELF_TEST).meta $(BUILD)/bad_trailing_text
	@printf 'X' >> $(BUILD)/bad_trailing_text
	$(call expect_refused,./$(HLOADER) $(SHELF_TEST).payload $(BUILD)/bad_trailing_text,$(BAD_META))
	$(call patch,$(SHELF_TEST).binmeta,bad_memsz,\000\000\000\000\000\000\000\000,72)
	$(call expect_refused,./$(HLOADER) $(SHELF_TEST).payload $(BUILD)/bad_memsz,$(BAD_META))
	$(call patch,$(SHELF_TEST).binmeta,bad_entry,\001,13)
	$(call expect_refused,./$(HLOADER) $(SHELF_TEST).payload $(BUILD)/bad_entry,$(BAD_ADDRESS))
	$(call patch,$(SHELF_TEST).binmeta,bad_dynamic,\001,93)
	$(call expect_refused,./$(HLOADER) $(SHELF_TEST).payload $(BUILD)/bad_dynamic,$(BAD_ADDRESS))
	$(call patch,$(SHELF_TEST).binmeta,bad_tls,\001,109)
	$(call expect_refused,./$(HLOADER) $(SHELF_TEST).payload $(BUILD)/bad_tls,$(BAD_ADDRESS))
	$(call patch,$(SHELF_TEST).binmeta,bad_tls_align,\003,128)
	$(call expect_refused,./$(HLOADER) $(SHELF_TEST).payload $(BUILD)/bad_tls_align,PT_TLS size or alignment)
	@head -c -1 $(SHELF_TEST).meta > $(BUILD)/bad_long_phdr_hex
	@printf '%08192d\n' 0 >> $(BUILD)/bad_long_phdr_hex
	$(call expect_refused,./$(HLOADER) $(SHELF_TEST).payload $(BUILD)/bad_long_phdr_hex,$(BAD_META))
	$(call patch,$(SHELF_TEST),bad_phoff,\000\000\000\020\000\000\000\000,32)
	$(call expect_refused,./$(LOADER) $(BUILD)/bad_phoff,header layout)
	@truncate -s 1048577 $(BUILD)/too_large
	$(call expect_refused,./$(LOADER) $(BUILD)/too_large,larger than the fixed)
	$(call patch,$(SHELF_TEST),bad_machine,\267,18)
	$(call expect_refused,$(STRIP) $(BUILD)/bad_machine $(BUILD)/x.payload $(BUILD)/x.meta,not a supported)
	@# A valid header table at offset 4096 instead of right after the ELF header
	$(call patch,$(SHELF_TEST),moved_phdrs,\000\020,32)
	@dd if=$(SHELF_TEST) of=$(BUILD)/moved_phdrs bs=8 skip=8 seek=512 count=21 conv=notrunc 2>/dev/null
	$(call expect_refused,$(STRIP) $(BUILD)/moved_phdrs $(BUILD)/x.payload $(BUILD)/x.meta,not shaped like)
	@echo "halfshelf corrupt tests: ok"

clean:
	rm -f $(LOADER) $(HLOADER)
	rm -rf $(BUILD)
