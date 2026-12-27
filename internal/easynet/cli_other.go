//go:build !windows

package easynet

import "os/exec"

func hideCLI(*exec.Cmd) {}
