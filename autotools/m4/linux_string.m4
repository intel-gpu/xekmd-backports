dnl #
dnl # v6.9-e6584c3964f2f
dnl # string: Allow 2-argument strscpy()
dnl #
AC_DEFUN([AC_STRSCPY_ARG3_PRESENT], [
        AC_KERNEL_DO_BACKGROUND([
                AC_KERNEL_TRY_COMPILE([
                        #include <linux/string.h>
                ],[
                        strscpy(NULL, NULL);
                ],[
		],[
                        AC_DEFINE(BPM_STRSCPY_ARG3_PRESENT, 1,
                                [strscpy() argument3 is not available])
                ])
        ])
])

dnl # v6.12-3942bb49728a
dnl # string: add mem_is_zero() helper to check if memory area is all zeros
AC_DEFUN([AC_MEM_IS_ZERO_NOT_PRESENT], [
        AC_KERNEL_DO_BACKGROUND([
                AC_KERNEL_TRY_COMPILE([
                        #include <linux/string.h>
                ],[
                        bool is_zero = mem_is_zero("", 1);
                        (void)is_zero;
                ],[
                ],[
                        AC_DEFINE(BPM_MEM_IS_ZERO_NOT_PRESENT, 1,
                                [mem_is_zero() is not available])
                ])
        ])
])
