dnl #
dnl # v6.18 - 53fbef56e07d
dnl # mm: introduce memdesc_flags_t
dnl #
AC_DEFUN([AC_MEMDESC_FLAGS_T_NOT_PRESENT], [
	AC_KERNEL_DO_BACKGROUND([
		AC_KERNEL_TRY_COMPILE([
			#include <linux/mm_types.h>
		],[
			memdesc_flags_t mdf = { .f = 0 };

			(void)mdf;
		],[
		],[
			AC_DEFINE(BPM_MEMDESC_FLAGS_T_NOT_PRESENT, 1,
				[memdesc_flags_t is not available])
		])
	])
])
