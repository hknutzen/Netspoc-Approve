package console

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/hknutzen/Netspoc-Approve/go/pkg/codefiles"
	"github.com/hknutzen/Netspoc-Approve/go/pkg/errlog"
	"github.com/hknutzen/Netspoc-Approve/go/pkg/program"
	"github.com/hknutzen/Netspoc-Approve/go/test/ciscosim"
	expect "github.com/tailscale/goexpect"
)

// expecter defines the interface for interacting with device sessions.
// It is implemented by both real SSH connections (*expect.GExpect) and
// simulated connections (ciscosim.fakeExpecter).
type expecter interface {
	Send(string) error
	Expect(*regexp.Regexp, time.Duration) (string, []string, error)
	Close() error
}

// Send output of goexpect to different log files.
type switchWriter struct {
	writer io.WriteCloser
}

// Log to active file after removing "\r" characters.
func (t *switchWriter) Write(p []byte) (int, error) {
	ln := len(p)
	if t.writer == nil {
		return ln, nil
	}
	p = bytes.ReplaceAll(p, []byte("\r\n"), []byte("\n"))
	n, err := t.writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return ln, err
}
func (t *switchWriter) Close() error {
	if t.writer == nil {
		return nil
	}
	defer func() { t.writer = nil }()
	return t.writer.Close()
}

type Conn struct {
	con          expecter
	promptRE     *regexp.Regexp
	Timeout      time.Duration
	ShortTimeout time.Duration
	log          *switchWriter
}

func GetSSHConn(spocFile, user string, cfg *program.Config, logLogin *os.File) (
	*Conn, error) {

	ip, pdp, err := codefiles.GetIPPDP(spocFile)
	if err != nil {
		return nil, err
	}
	cmd := []string{"ssh", "-l", user, ip}
	if pdp != "" && !isThisServer(pdp, cfg) {
		cmd = append(cmd,
			[]string{"-o", "ProxyCommand ssh " + pdp + " -W %h:%p"}...)
	}
	short := time.Duration(cfg.LoginTimeout) * time.Second

	var con expecter
	logger := &switchWriter{writer: logLogin}

	// Always treat SIMULATE_ROUTER as a scenario file path when set.
	if simul := os.Getenv("SIMULATE_ROUTER"); simul != "" {
		device := codefiles.GetHostname(spocFile)
		con, _, err = ciscosim.SpawnScenarioFake(
			device, simul, int(short.Seconds()), logger)
	} else {
		con, _, err = expect.SpawnWithArgs(cmd, short,
			expect.PartialMatch(true),
			expect.Tee(logger),
		)
	}
	if err != nil {
		return nil, err
	}

	return &Conn{
		con:          con,
		log:          logger,
		Timeout:      time.Duration(cfg.Timeout) * time.Second,
		ShortTimeout: short,
	}, nil
}

// Check if ip is located on this server. Otherwise ip is used as proxy server.
func isThisServer(ip string, cfg *program.Config) bool {
	// If ServerIPList isn't configured, never use a proxy server.
	if len(cfg.ServerIPList) == 0 {
		return true
	}
	for _, serverIP := range cfg.ServerIPList {
		if ip == serverIP.String() {
			return true
		}
	}
	return false
}

func (c *Conn) SetLogFH(fh *os.File) {
	c.log.writer = fh
}

func (c *Conn) Close() {
	if c.con != nil {
		c.SetLogFH(nil)
		c.con.Send("exit\n")
	}
}

// Wait for prompt.
// Remove all "\r" characters in output for simplicity.
func (c *Conn) expectLog(prompt *regexp.Regexp, t time.Duration,
) (string, error) {
	out, _, err := c.con.Expect(prompt, t)
	out = strings.ReplaceAll(out, "\r\n", "\n")
	return out, err
}

func (c *Conn) WaitLogin(prompt string) string {
	out, err := c.expectLog(regexp.MustCompile(prompt), c.ShortTimeout)
	if err != nil {
		errlog.Abort("while waiting for login prompt '%s': %v", prompt, err)
	}
	return out
}

func (c *Conn) WaitShort(prompt string) string {
	out, err := c.expectLog(regexp.MustCompile(prompt), c.ShortTimeout)
	if err != nil {
		errlog.Abort("while waiting for prompt '%s': %v", prompt, err)
	}
	return out
}

func (c *Conn) waitPrompt(re *regexp.Regexp) string {
	out, err := c.expectLog(re, c.Timeout)
	if err != nil {
		errlog.Abort("while waiting for prompt '%s': %v", re, err)
	}
	return out
}

func (c *Conn) TryPrompt() bool {
	// timeout == 0 => Just dump the buffer and exit.
	_, _, err := c.con.Expect(c.promptRE, 0)
	return err == nil
}

func (c *Conn) Send(cmd string) {
	c.con.Send(cmd + "\n")
}

func (c *Conn) IssueCmd(cmd, re string) string {
	c.Send(cmd)
	return c.waitPrompt(regexp.MustCompile(re))
}

func (c *Conn) SendCmd(cmd string) {
	c.Send(cmd)
	c.waitPrompt(c.promptRE)
}

func (c *Conn) GetCmdOutput(cmd string) string {
	c.Send(cmd)
	return c.StripEcho(cmd, c.GetOutput())
}

func (c *Conn) GetOutput() string {
	out := c.waitPrompt(c.promptRE)
	out = c.StripStdPrompt(out)
	return out
}

func (c *Conn) SetStdPrompt(p *regexp.Regexp) {
	c.promptRE = p
}

func (c *Conn) StripStdPrompt(s string) string {
	loc := c.promptRE.FindStringIndex(s)
	if loc == nil {
		errlog.Abort("Missing prompt '%s' in response:\n'%v'", c.promptRE, s)
	}
	i := loc[0]
	// Don't remove trailing "\n".
	return s[:i+1]
}

func (c *Conn) StripEcho(cmd, s string) string {
	cShort := cmd
	cmd += "\n"
	if len(s) < len(cmd) || s[:len(cmd)] != cmd {
		errlog.Abort("Got unexpected echo in response to '%s':\n%v", cShort, s)
	}
	return s[len(cmd):]
}
