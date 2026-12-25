// Ends while its threads start and end, once for each time that it is asked to.
package main

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 {
		wait, _ := strconv.Atoi(os.Args[1])
		for range 4 {
			go func() {
				for {
					// A thread that is locked when its work is over ends too.
					go func() { runtime.LockOSThread(); syscall.Getppid() }()
					runtime.Gosched()
				}
			}()
		}
		time.Sleep(time.Duration(wait) * time.Microsecond)
		os.Exit(3)
	}
	for i := range 600 {
		run := exec.Command("/proc/self/exe", strconv.Itoa(i*3))
		run.Run()
		if run.ProcessState.ExitCode() != 3 {
			println("wrong", run.ProcessState.String())
		}
	}
	println("done")
}
