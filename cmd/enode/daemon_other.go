//go:build !unix

package main

import "os/exec"

func setDaemonSysProcAttr(*exec.Cmd) {}
