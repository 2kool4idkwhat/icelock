package main

import (
	"icelock/log"
	"os"
	"strings"

	"github.com/landlock-lsm/go-landlock/landlock"
	llsys "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"kernel.org/pub/linux/libs/security/libcap/cap"
)

const (
	// The set of access rights that apply to files
	accessFile landlock.AccessFSSet = llsys.AccessFSExecute | llsys.AccessFSWriteFile | llsys.AccessFSTruncate | llsys.AccessFSReadFile | llsys.AccessFSIoctlDev | llsys.AccessFSResolveUnix

	// The set of access rights associated with read access
	accessFSRead landlock.AccessFSSet = llsys.AccessFSReadFile | llsys.AccessFSReadDir

	// The set of access rights associated with write access
	accessFSWrite landlock.AccessFSSet = llsys.AccessFSWriteFile | llsys.AccessFSTruncate | llsys.AccessFSRemoveDir | llsys.AccessFSRemoveFile | llsys.AccessFSMakeDir | llsys.AccessFSMakeReg | llsys.AccessFSMakeSock | llsys.AccessFSMakeFifo | llsys.AccessFSMakeSym | llsys.AccessFSRefer | llsys.AccessFSIoctlDev

	// The set of access rights associated with device node creation
	//
	// Not included in accessFSWrite because it's unnecessary in most cases
	// since creating device nodes also requires CAP_MKNOD
	accessFSMakeDev landlock.AccessFSSet = llsys.AccessFSMakeChar | llsys.AccessFSMakeBlock

	// The set of access rights associated with read/write access
	accessFSReadWrite landlock.AccessFSSet = accessFSRead | accessFSWrite

	// The full set of filesystem access rights
	accessFSAll landlock.AccessFSSet = accessFSReadWrite | accessFSMakeDev | llsys.AccessFSExecute | llsys.AccessFSResolveUnix

	// The set of access rights that covers binding to TCP/UDP ports
	accessNetBind landlock.AccessNetSet = llsys.AccessNetBindTCP | llsys.AccessNetBindUDP

	// The set of access rights that covers connecting to TCP/UDP ports
	accessNetConnect landlock.AccessNetSet = llsys.AccessNetConnectTCP | llsys.AccessNetConnectSendUDP
)

var home string

func init() {
	home = os.Getenv("HOME")

	if home == "" {
		log.Error("$HOME is not set")
		os.Exit(1)
	}
}

func setupLandlock(cfg *config) {
	var rules []landlock.Rule

	var handledAccessFs landlock.AccessFSSet
	var handledAccessNet landlock.AccessNetSet
	var scopedAccess landlock.ScopedSet
	var handledPerms landlock.PermissionSet = llsys.PermissionCapabilityUse

	if cfg.FsRestricted {
		handledAccessFs = accessFSAll

		for _, path := range cfg.FsRO {
			rules = append(rules, roPath(path))
		}
		for _, path := range cfg.FsRX {
			rules = append(rules, rxPath(path))
		}
		for _, path := range cfg.FsRW {
			rules = append(rules, rwPath(path))
		}
		for _, path := range cfg.FsUnix {
			rules = append(rules, unixPath(path))
		}

		if len(cfg.FsRX) == 0 && !cfg.SeccompPrint {
			log.Error("Can't run the app, no executable paths were specified with the '--rx' flag")
		}
	}

	if cfg.NetRestricted {
		if !cfg.NetBindAll {
			handledAccessNet |= accessNetBind

			for _, port := range cfg.NetBindTCP {
				log.Debug("Allowing binding to TCP port %v", port)

				rules = append(rules, landlock.BindTCP(port))
			}

			for _, port := range cfg.NetBindUDP {
				log.Debug("Allowing binding to UDP port %v", port)

				rules = append(rules, landlock.BindUDP(port))
			}
		}

		if !cfg.NetConnectAll {
			handledAccessNet |= accessNetConnect

			for _, port := range cfg.NetConnect {
				log.Debug("Allowing connecting to TCP/UDP port %v", port)

				rules = append(rules,
					landlock.ConnectTCP(port),
					landlock.ConnectSendUDP(port),
				)
			}
		}
	}

	if cfg.SignalsScoped {
		scopedAccess |= llsys.ScopeSignal
	}

	if cfg.AbstractUnixScoped {
		scopedAccess |= llsys.ScopeAbstractUnixSocket
	}

	if cfg.NamespacesRestricted {
		handledPerms |= llsys.PermissionNamespaceUse
	}

	for _, capName := range cfg.CapAllowed {
		capName = strings.ToLower(capName)

		resolvedCap, err := cap.FromName(capName)
		if err != nil {
			log.Error(`Failed to resolve capability name "%s": %v`, capName, err)
			os.Exit(1)
		}

		log.Debug("Allowing capability %s (%d)", capName, resolvedCap)

		rules = append(rules,
			landlock.UseCapabilities(int(resolvedCap)),
		)
	}

	llConfig := landlock.Config{
		HandledAccessFS:    handledAccessFs,
		HandledAccessNet:   handledAccessNet,
		Scoped:             scopedAccess,
		HandledPermissions: handledPerms,
	}
	llConfig = llConfig.DisableLoggingForOriginatingProcess()

	if cfg.AuditLogNewExecOn {
		llConfig = llConfig.EnableLoggingForSubprocesses()
	}
	if cfg.AuditLogSubdomainsOff {
		llConfig = llConfig.DisableLoggingForSubdomains()
	}

	if cfg.BestEffort {
		llConfig = llConfig.BestEffort()
	}

	log.Info("Landlock config: %s", llConfig.String())

	err := llConfig.Restrict(rules...)
	if err != nil {
		log.Error("Failed to apply landlock restrictions: %v", err)
		os.Exit(1)
	}
	log.Info("Applied landlock restrictions")
}

func isDir(path string) bool {
	fileInfo, err := os.Stat(path)

	if err != nil {
		return false
	}

	return fileInfo.IsDir()
}

func expandTilde(path string) string {
	if strings.HasPrefix(path, "~") {
		return strings.Replace(path, "~", home, 1)
	}

	return path
}

func rxPath(path string) landlock.FSRule {
	expandedPath := expandTilde(path)
	log.Debug("Adding RX path %s", expandedPath)

	accessRights := accessFSRead&accessFile | llsys.AccessFSExecute

	if isDir(expandedPath) {
		accessRights = accessFSRead | llsys.AccessFSExecute
	}

	return landlock.PathAccess(accessRights, expandedPath).IgnoreIfMissing()
}

func roPath(path string) landlock.FSRule {
	expandedPath := expandTilde(path)
	log.Debug("Adding RO path %s", expandedPath)

	accessRights := accessFSRead & accessFile

	if isDir(expandedPath) {
		accessRights = accessFSRead
	}

	return landlock.PathAccess(accessRights, expandedPath).IgnoreIfMissing()
}

func rwPath(path string) landlock.FSRule {
	expandedPath := expandTilde(path)
	log.Debug("Adding RW path %s", expandedPath)

	accessRights := accessFSReadWrite & accessFile

	if isDir(expandedPath) {
		accessRights = accessFSReadWrite
	}

	return landlock.PathAccess(accessRights, expandedPath).IgnoreIfMissing()
}

func unixPath(path string) landlock.FSRule {
	expandedPath := expandTilde(path)
	log.Debug("Adding unix socket path %s", expandedPath)

	return landlock.PathAccess(llsys.AccessFSResolveUnix, expandedPath).IgnoreIfMissing()
}
