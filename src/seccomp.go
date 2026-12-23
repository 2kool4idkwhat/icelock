package main

import (
	"golang.org/x/sys/unix"
	"os"

	"icelock/log"

	"github.com/seccomp/libseccomp-golang"
)

type seccompRule struct {
	Action   seccomp.ScmpAction
	Syscall  seccomp.ScmpSyscall
	Arg      uint
	Op       seccomp.ScmpCompareOp
	OpValue1 uint64
	OpValue2 uint64
}

func setupSeccomp(cfg *config) {

	if cfg.SeccompEnabled {
		actionAllow := seccomp.ActAllow
		actionEPERM := seccomp.ActErrno.SetReturnCode(int16(unix.EPERM))
		actionENOSYS := seccomp.ActErrno.SetReturnCode(int16(unix.ENOSYS))
		actionEAFNOSUPPORT := seccomp.ActErrno.SetReturnCode(int16(unix.EAFNOSUPPORT))

		filter, err := seccomp.NewFilter(actionAllow)
		if err != nil {
			log.Error("Failed to create a seccomp filter context: %v", err)
			os.Exit(1)
		}
		filter.SetOptimize(2)

		blockedSyscallsEPERM := []string{}

		blockedSyscallsENOSYS := []string{
			// io_uring can be used to bypass LANDLOCK_ACCESS_FS_IOCTL_DEV [1]
			//
			// io_uring can be used to create sockets without the socket() syscall [2]
			// which in theory allows bypassing our seccomp-based socket family restrictions
			//
			// We could use a BPF filter [3] to block only the offending opcodes, but I decided
			// it's not worth the complexity given io_uring's poor security track record [4]
			//
			// [1]: https://github.com/landlock-lsm/linux/issues/65
			// [2]: https://gist.github.com/rusty-snake/4fc70c99b9ec53292c90546b790f7429
			// [3]: https://kernelnewbies.org/Linux_7.0#Better_io_uring_support_for_filters
			// [4]: https://security.googleblog.com/2023/06/learnings-from-kctf-vrps-42-linux.html
			//
			// ENOSYS so that the app falls back to something else
			"io_uring_enter",
			"io_uring_register",
			"io_uring_setup",
		}

		rules := []seccompRule{
			// modern distros should disable TIOCSTI, but we block it in case they don't.
			// See https://wiki.gnoack.org/TiocstiTioclinuxSecurityProblems
			//
			// NOTE: if TIOCSTI is blocked by the sysctl, the error will be EIO
			{
				Action:   actionEPERM,
				Syscall:  unix.SYS_IOCTL,
				Arg:      1,
				Op:       seccomp.CompareMaskedEqual,
				OpValue1: 0xFFFFFFFF,
				OpValue2: unix.TIOCSTI,
			},

			// TIOCLINUX needs CAP_SYS_ADMIN, but we block it anyway as there's no
			// legitimate reason to use it
			{
				Action:   actionEPERM,
				Syscall:  unix.SYS_IOCTL,
				Arg:      1,
				Op:       seccomp.CompareMaskedEqual,
				OpValue1: 0xFFFFFFFF,
				OpValue2: unix.TIOCLINUX,
			},
		}

		// most apps shouldn't be able to use features intended for debuggers
		if !cfg.DevelSys {
			blockedSyscallsEPERM = append(blockedSyscallsEPERM,
				// performance monitoring
				"perf_event_open",

				// landlock and yama both already prevent ptracing processes outside the
				// sandbox, but this prevents ptracing processes WITHIN the sandbox
				"ptrace",
			)
		}

		// landlock can't restrict chmod as of ABI v10
		// see https://github.com/landlock-lsm/linux/issues/11
		if !cfg.Chmod && cfg.FsRestricted {
			blockedSyscallsEPERM = append(blockedSyscallsEPERM,
				"chmod",
				"fchmod",
				"fchmodat",
				"fchmodat2",
			)
		}

		// landlock can't restrict xattrs as of ABI v10, so block changing them (but not reading them)
		if !cfg.Xattr && cfg.FsRestricted {
			blockedSyscallsEPERM = append(blockedSyscallsEPERM,
				"setxattr",
				"setxattrat",
				"lsetxattr",
				"fsetxattr",

				"removexattr",
				"removexattrat",
				"lremovexattr",
				"fremovexattr",
			)
		}

		// reduce the exposed kernel surface
		if !cfg.Emulation {
			blockedSyscallsEPERM = append(blockedSyscallsEPERM,
				"modify_ldt",
			)

			rules = append(rules,
				// only allow PER_LINUX (0). Ideally we would also allow 0xFFFFFFFF (special value
				// that's used for checking the current personality without changing it) but I don't
				// think that's possible with libseccomp on a denylist filter
				seccompRule{
					Action:   actionEPERM,
					Syscall:  unix.SYS_PERSONALITY,
					Arg:      0,
					Op:       seccomp.CompareNotEqual,
					OpValue1: 0,
				},

				// https://docs.kernel.org/admin-guide/syscall-user-dispatch.html
				seccompRule{
					Action:   actionEPERM,
					Syscall:  unix.SYS_PRCTL,
					Arg:      0,
					Op:       seccomp.CompareEqual,
					OpValue1: unix.PR_SET_SYSCALL_USER_DISPATCH,
				},
			)
		}

		// landlock can't restrict chown as of ABI v10
		if !cfg.PrivilegedSys && cfg.FsRestricted {
			blockedSyscallsEPERM = append(blockedSyscallsEPERM,
				"chown",
				"chown32",
				"fchown",
				"fchown32",
				"fchownat",
				"lchown",
				"lchown32",
			)
		}

		// block some syscalls that unprivileged processes shouldn't be able to use anyway
		// to reduce the exposed kernel surface
		if !cfg.PrivilegedSys {
			blockedSyscallsEPERM = append(blockedSyscallsEPERM,
				// @module systemd group
				"delete_module",
				"finit_module",
				"init_module",

				// @reboot systemd group
				"kexec_file_load",
				"kexec_load",
				"reboot",

				// @swap systemd group
				"swapoff",
				"swapon",

				// raw I/O port access
				"iopl",
				"ioperm",

				// these *could* be used by unprivileged processes, but most distros
				// disable that
				"bpf",
				"syslog", // dmesg
				"userfaultfd",

				// misc
				"acct",
				"lookup_dcookie",
				"vhangup",
			)
		}

		// TODO: can we block implict MFD_EXEC when vm.memfd_noexec=0 ?
		// (without hardcoding every flag combination)
		if cfg.BlockMfdExec {
			rules = append(rules, seccompRule{
				Action:   actionEPERM,
				Syscall:  unix.SYS_MEMFD_CREATE,
				Arg:      1,
				Op:       seccomp.CompareMaskedEqual,
				OpValue1: unix.MFD_EXEC,
				OpValue2: unix.MFD_EXEC,
			})
		}

		// TODO: replace this with a landlock-based implementation once available
		if !cfg.UserNamespaces {
			rules = append(rules,
				// TODO: test on arm64 (since apparently the clone() syscall args order is
				//  different there)
				seccompRule{
					Action:   actionEPERM,
					Syscall:  unix.SYS_CLONE,
					Arg:      0,
					Op:       seccomp.CompareMaskedEqual,
					OpValue1: unix.CLONE_NEWUSER,
					OpValue2: unix.CLONE_NEWUSER,
				},

				seccompRule{
					Action:   actionEPERM,
					Syscall:  unix.SYS_UNSHARE,
					Arg:      0,
					Op:       seccomp.CompareMaskedEqual,
					OpValue1: unix.CLONE_NEWUSER,
					OpValue2: unix.CLONE_NEWUSER,
				},
			)

			// seccomp can't look into clone3() args, so we block it with ENOSYS so that the app
			// falls back to clone(). Flatpak also does this
			blockedSyscallsENOSYS = append(blockedSyscallsENOSYS, "clone3")
		}

		// most apps don't need to access the kernel keyring
		if !cfg.Keyring {
			blockedSyscallsEPERM = append(blockedSyscallsEPERM,
				"add_key",
				"keyctl",
				"request_key",
			)
		}

		// block posix message queues since that's ipc which landlock can't (fully)
		// restrict yet, and they're very rarely used anyway
		// see https://github.com/landlock-lsm/linux/issues/29
		if !cfg.PosixMQ {
			blockedSyscallsEPERM = append(blockedSyscallsEPERM,
				"mq_getsetattr",
				"mq_notify",
				"mq_open",
				"mq_timedreceive",
				"mq_timedsend",
				"mq_unlink",
			)
		}

		// block sysv message queues since that's ipc which landlock can't restrict yet,
		// and they're very rarely used anyway
		// see https://github.com/landlock-lsm/linux/issues/30
		if !cfg.SysvMQ {
			blockedSyscallsEPERM = append(blockedSyscallsEPERM,
				"msgget",
				"msgsnd",
				"msgrcv",
				"msgctl",
			)
		}

		for _, syscall := range blockedSyscallsEPERM {
			err := filter.AddRule(getSyscall(syscall), actionEPERM)
			if err != nil {
				panic(err)
			}
		}
		for _, syscall := range blockedSyscallsENOSYS {
			err := filter.AddRule(getSyscall(syscall), actionENOSYS)
			if err != nil {
				panic(err)
			}
		}
		log.Debug("Blocked syscalls: %v (EPERM), %v (ENOSYS)", blockedSyscallsEPERM, blockedSyscallsENOSYS)

		blockedAf := []uint64{}

		// TODO: should we add more fine grained netlink permissions?
		if !cfg.AfNetlink {
			blockedAf = append(blockedAf, unix.AF_NETLINK)
		}

		if !cfg.AfInet && cfg.NetRestricted {
			blockedAf = append(blockedAf, unix.AF_INET, unix.AF_INET6)
		}

		// block everything other than AF_UNIX (1), AF_INET (2), AF_INET6 (10), and
		// AF_NETLINK (16)
		if !cfg.AfObscure {
			rules = append(rules, seccompRule{
				Action:   actionEAFNOSUPPORT,
				Syscall:  unix.SYS_SOCKET,
				Arg:      0,
				Op:       seccomp.CompareGreater,
				OpValue1: 16,
			})

			for i := range 16 {
				switch i {
				case unix.AF_UNIX, unix.AF_INET, unix.AF_INET6, unix.AF_NETLINK:
					continue
				default:
					blockedAf = append(blockedAf, uint64(i))
				}
			}
		}

		for _, af := range blockedAf {
			rules = append(rules, seccompRule{
				Action:   actionEAFNOSUPPORT,
				Syscall:  unix.SYS_SOCKET,
				Arg:      0,
				Op:       seccomp.CompareEqual,
				OpValue1: af,
			})
		}

		for _, rule := range rules {
			condition, err := seccomp.MakeCondition(rule.Arg, rule.Op, rule.OpValue1, rule.OpValue2)
			if err != nil {
				panic(err)
			}
			err = filter.AddRuleConditional(rule.Syscall, rule.Action, []seccomp.ScmpCondition{condition})
			if err != nil {
				panic(err)
			}
		}

		if cfg.SeccompPrint {
			err := filter.ExportPFC(os.Stdout)
			if err != nil {
				log.Error("Failed to export seccomp filter: %v", err)
				os.Exit(1)
			}
			os.Exit(0)
		}
		if cfg.SeccompPrintBPF {
			err := filter.ExportBPF(os.Stdout)
			if err != nil {
				log.Error("Failed to export seccomp filter: %v", err)
				os.Exit(1)
			}
			os.Exit(0)
		}
		err = filter.Load()
		if err != nil {
			log.Error("Failed to apply seccomp filter: %v", err)
			os.Exit(1)
		}
		log.Info("Applied seccomp filter")
	}
}

func getSyscall(name string) seccomp.ScmpSyscall {

	syscall, err := seccomp.GetSyscallFromName(name)
	if err != nil {
		log.Error("Failed to get syscall '%s': %v", name, err)
		os.Exit(1)
	}

	return syscall
}
