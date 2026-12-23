format ELF64 executable 3

include "utils.inc"

; This file keeps the high level control flow for the SHELF focused loader:
;   1. read and validate the target ELF
;   2. enforce the narrow SHELF image shape
;   3. map the one PT_LOAD segment
;   4. apply the direct entry relocation subset
;   5. rebuild the initial process stack
;   6. jump directly into the target image
;
; Supporting data lives in:
;   loader/rodata.inc
;   loader/rwdata.inc

segment readable executable
entry $
; Parse the loader's own initial stack.
;
; Linux starts us with:
;   [rsp + 0]  = argc
;   [rsp + 8]  = argv[0]
;   [rsp + 16] = argv[1]
;
; This loader expects exactly one target path argument, so the loaded SHELF
; program sees a rewritten argv where its argv[0] becomes the path we were
; given as argv[1]
    mov rcx, [rsp]                                ; loader argc as provided by the kernel at process entry
    cmp rcx, 2                                    ; we need one target argument in addition to argv[0]
    jl usage
    mov rax, rcx                                  ; copy argc so we can derive the target's future argc
    dec rax                                       ; target argc = loader argc - 1 because argv[0] becomes the target path
    mov [targetArgc], rax                         ; save the argc value the loaded program should eventually observe
    lea rax, [rsp + 16]                          ; loader argv[1], which becomes target argv[0]
    mov [targetArgv], rax                         ; save the original argv vector position for later stack rebuilding
    mov rax, [rsp + 16]
    mov [targetPath], rax                           ; remember the requested target path for open(2) and AT_EXECFN patching
    ; Debug tracing is controlled by the loader's own environment, not the
    ; target program's future environment
    lea rbx, [rsp + rcx * 8 + 16]                 ; first envp entry after argv[] and its NULL
    call scanDebugEnv
; Open the target image and read it into the loader's staging buffer.
; The actual PT_LOAD mapping later copies from this in-memory image
    mov rdi, [targetPath]
    mov rsi, O_RDONLY                             ; open the target read only because the loader never writes to it
    xor rdx, rdx                                  ; open(2) mode is unused without O_CREAT
    mov rax, SYS_OPEN
    syscall
    test rax, rax
    js openFailed
    mov [targetFd], rax
; Query the target file metadata.
;
; The loader mainly cares about st_size so it can bound header reads and the
; whole file staging read into buffer
    mov rdi, [targetFd]
    lea rsi, [fstat]
    mov rax, SYS_FSTAT
    syscall
    test rax, rax
    js fstatFailed
; Read just the ELF header first.
;
; This is enough to validate the target type and discover where the phdr table
; lives before committing to the whole file staging read
    mov rdi, [targetFd]
    lea rsi, [ehdr]
    mov rdx, sizeof.EHDR
    mov r10, 0
    mov rax, SYS_PREAD64
    syscall
    cmp rax, sizeof.EHDR
    jne headerReadFailed
; Stage the entire target file in memory.
;
; Later PT_LOAD mapping code copies segment bytes out of this buffer into
; their final anonymous mappings
    cmp qword [fstat.st_size], BUFFER_SIZE
    jg fileTooLarge
    mov rdi, [targetFd]
    lea rsi, [buffer]                             ; beginning of the fixed staging buffer
    mov rdx, [fstat.st_size]
    mov rax, SYS_READ
    syscall
    cmp rax, [fstat.st_size]
    jne fileReadFailed
include "loader/validate.inc"
; Map the one PT_LOAD and copy its file bytes in. Fresh pages are already zero,
; so bss needs no work
loadImage:
    mov rax, [loadFilesz]
    cmp rax, [loadMemsz]
    ja invalidSegment
    cmp rax, [fstat.st_size]
    ja invalidSegment
    mov rax, [loadMemsz]
    lea rbx, [buffer]
    add rbx, [ehdr.phoff]
    call mapImageAndStack
    lea rsi, [buffer]
    mov rdi, [baseAddr]
    mov rcx, [loadFilesz]
    rep movsb
    mov rax, [ehdr.phoff]
    cmp rax, [loadFilesz]
    jae relocate                                  ; headers outside the image leave AT_PHDR at 0
    add rax, [baseAddr]
    mov [phdrRuntime], rax

include "loader/reloc.inc"
include "loader/stack.inc"
include "loader/common.inc"

; Error exits only halfshelf reaches. They all go through writeError, so
; every message lands on stderr
unsupportedType:
    lea rsi, [unsupportedTypeMsg]
    mov rdx, unsupportedTypeMsgLen
    jmp writeError

unsupportedInterp:
    lea rsi, [unsupportedInterpMsg]
    mov rdx, unsupportedInterpMsgLen
    jmp writeError

invalidShelf:
    lea rsi, [invalidShelfMsg]
    mov rdx, invalidShelfMsgLen
    jmp writeError

headerReadFailed:
    lea rsi, [headerReadFailedMsg]
    mov rdx, headerReadFailedMsgLen
    jmp writeError

invalidElf:
    lea rsi, [invalidElfMsg]
    mov rdx, invalidElfMsgLen
    jmp writeError

invalidLayout:
    lea rsi, [invalidLayoutMsg]
    mov rdx, invalidLayoutMsgLen
    jmp writeError

invalidSegment:
    lea rsi, [invalidSegmentMsg]
    mov rdx, invalidSegmentMsgLen
    jmp writeError

invalidArch:
    lea rsi, [invalidArchMsg]
    mov rdx, invalidArchMsgLen
    jmp writeError

usage:
    lea rsi, [versionMsg]
    mov rdx, versionMsgLen
    mov rdi, STDOUT
    mov rax, SYS_WRITE
    syscall
    lea rsi, [usageMsg]
    mov rdx, usageMsgLen
    mov rdi, STDOUT
    mov rax, SYS_WRITE
    syscall
    mov [exitStatus], 1
    jmp exit

segment readable
include "loader/rodata.inc"

segment readable writeable
include "loader/rwdata.inc"
