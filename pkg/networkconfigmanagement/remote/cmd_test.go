// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025-present Datadog, Inc.

//go:build test

package remote

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/DataDog/datadog-agent/pkg/networkconfigmanagement/profile"
)

func mustSession(t *testing.T, client *ssh.Client) *ssh.Session {
	session, err := client.NewSession()
	require.NoError(t, err)
	t.Cleanup(func() {
		session.Close()
	})
	return session
}

func TestCommand(t *testing.T) {
	srv := StartFakeSSHServer(t, map[string]FakeResponse{
		"show version": Ok("Fakesco fOS\n"),
		"show venison": Fail("bad command", 1),
	})
	client := MustConnect(t, srv)

	for _, tc := range []struct {
		name      string
		cmd       *profile.Command
		expected  string
		expectErr bool
	}{{
		name: "unchecked_command",
		cmd: &profile.Command{
			Command: "show version",
		},
		expected: "Fakesco fOS\n",
	}, {
		name: "valid_command",
		cmd: &profile.Command{
			Command: "show version",
			Validator: profile.Validator{
				Require: []*regexp.Regexp{regexp.MustCompile("Fakesco")},
				Reject:  []*regexp.Regexp{regexp.MustCompile("Realco")},
			},
		},
		expected: "Fakesco fOS\n",
	}, {
		name: "missing_req",
		cmd: &profile.Command{
			Command: "show version",
			Validator: profile.Validator{
				Require: []*regexp.Regexp{regexp.MustCompile("Realco")},
			},
		},
		expectErr: true,
	}, {
		name: "has_rejection",
		cmd: &profile.Command{
			Command: "show version",
			Validator: profile.Validator{
				Reject: []*regexp.Regexp{regexp.MustCompile("Fakesco")},
			},
		},
		expectErr: true,
	}, {
		name: "command_fails",
		cmd: &profile.Command{
			Command: "show venison",
			Validator: profile.Validator{
				Require: []*regexp.Regexp{regexp.MustCompile("Fakesco")},
				Reject:  []*regexp.Regexp{regexp.MustCompile("Realco")},
			},
		},
		expectErr: true,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			session := mustSession(t, client)
			result, err := ExecuteCommand(context.Background(), session, tc.cmd)
			if tc.expectErr {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.expected, string(result))
			}
		})
	}
}

func TestSCPCommand(t *testing.T) {
	srv := StartFakeSSHServerWithFunc(t, func(command string, stdin io.Reader, stdout, stderr io.Writer) (returnCode uint32) {
		switch command {
		case "scp -t /tmp/foo.txt":
			stdout.Write([]byte{0, 0})
			// wait for the other end to write some data so we don't close stdin early
			stdin.Read(make([]byte, 100))
			return 0
		case "scp -t /tmp/permission.txt":
			fmt.Fprint(stdout, "\x01permission denied")
			stdin.Read(make([]byte, 100))
			return 1
		case "scp -t /tmp/feedback.txt":
			fmt.Fprint(stdout, "\x00\x00returning feedback")
			// wait for the other end to write some data so we don't close stdin early
			stdin.Read(make([]byte, 100))
			return 0
		}
		fmt.Fprintf(stderr, "unknown command: %s\n", command)
		return 127
	})
	client := MustConnect(t, srv)
	for _, tc := range []struct {
		name      string
		cmd       *profile.SCPCommand
		expected  string
		expectErr string
	}{{
		name: "unchecked_command",
		cmd: &profile.SCPCommand{
			RemoteCommand: "scp",
			Filepath:      "/tmp/foo.txt",
		},
		expected: "",
	}, {
		name: "failing_command",
		cmd: &profile.SCPCommand{
			RemoteCommand: "scp",
			Filepath:      "/tmp/permission.txt",
		},
		expectErr: "permission denied",
	}, {
		name: "validate_response",
		cmd: &profile.SCPCommand{
			RemoteCommand: "scp",
			Filepath:      "/tmp/feedback.txt",
			Validator: profile.Validator{
				Require: []*regexp.Regexp{
					regexp.MustCompile("feedback"),
				},
			},
		},
		expected: "returning feedback",
	}, {
		name: "invalid_response",
		cmd: &profile.SCPCommand{
			RemoteCommand: "scp",
			Filepath:      "/tmp/feedback.txt",
			Validator: profile.Validator{
				Reject: []*regexp.Regexp{
					regexp.MustCompile("feedback"),
				},
			},
		},
		expectErr: "feedback",
	}} {
		t.Run(tc.name, func(t *testing.T) {
			session := mustSession(t, client)
			response, err := ExecuteSCP(context.Background(), session, tc.cmd, "this is the data")
			if tc.expectErr != "" {
				assert.ErrorContains(t, err, tc.expectErr)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.expected, response)
			}
		})
	}
}

func TestSCPCommand_Timeout(t *testing.T) {
	srv := StartFakeSSHServerWithFunc(t, func(command string, stdin io.Reader, stdout, stderr io.Writer) (returnCode uint32) {
		io.WriteString(stdout, "\x01some random data but it never closes")
		time.Sleep(time.Second * 10)
		return 0
	})
	client := MustConnect(t, srv)
	session := mustSession(t, client)
	ctx, cancel := context.WithTimeout(t.Context(), time.Microsecond)
	defer cancel()
	_, err := ExecuteSCP(ctx, session, &profile.SCPCommand{
		RemoteCommand: "scp",
		Filepath:      "/ignored.txt",
	}, "this is the data")
	assert.ErrorContains(t, err, "context deadline exceeded")
}
