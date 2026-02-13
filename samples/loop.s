# samples/loop.s
.text
.globl main
main:
    pushq %rbp
    movq  %rsp, %rbp

    movl  $0, %eax
    movl  $10, %ecx

.Loop:
    movl  %eax, %ebx
    movl  %ebx, %edx      # redundant mov chain (eax->ebx, ebx->edx)

    addl  $1, %eax
    subl  $1, %ecx
    jne   .Loop           # backward jump => loop

    pushq %rax
    popq  %rax            # push+pop no-op suggestion

    popq  %rbp
    ret
