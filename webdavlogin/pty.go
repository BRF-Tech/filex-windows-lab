package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// answered is what a program on a terminal printed, and how often it was
// answered.
type answered struct {
	screen string
	typed  int
	stuck  bool // the terminal was still open 5 seconds after the program ended
}

// onTerminal runs cmd on a terminal of its own and types user after
// "username:" and password after "password:" (any case), each once and only
// after the question.
func onTerminal(cmd *exec.Cmd, user, password string) (answered, error) {
	master, slave, err := terminal()
	if err != nil {
		return answered{}, err
	}
	defer master.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	err = cmd.Start()
	slave.Close()
	if err != nil {
		return answered{}, err
	}
	var screen strings.Builder
	from, typed := 0, 0
	questions := [2][2]string{{"username:", user}, {"password:", password}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			screen.Write(buf[:n])
			for typed < 2 {
				i := strings.Index(strings.ToLower(screen.String()[from:]), questions[typed][0])
				if i < 0 {
					break
				}
				from += i + len(questions[typed][0])
				master.WriteString(questions[typed][1] + "\n")
				typed++
			}
			if err != nil {
				return
			}
		}
	}()
	err = cmd.Wait()
	select {
	case <-done:
		return answered{screen: screen.String(), typed: typed}, err
	case <-time.After(5 * time.Second):
		return answered{stuck: true}, err
	}
}

func terminal() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	fd := int(master.Fd())
	if err = unix.IoctlSetInt(fd, unix.TIOCPTYGRANT, 0); err != nil {
		return nil, nil, err
	}
	if err = unix.IoctlSetInt(fd, unix.TIOCPTYUNLK, 0); err != nil {
		return nil, nil, err
	}
	var name [128]byte
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); e != 0 {
		return nil, nil, e
	}
	slave, err = os.OpenFile(unix.ByteSliceToString(name[:]), os.O_RDWR|unix.O_NOCTTY, 0)
	return master, slave, err
}
