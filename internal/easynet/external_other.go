//go:build !windows

package easynet

import "os/exec"

func hideExternal(*exec.Cmd) {}
