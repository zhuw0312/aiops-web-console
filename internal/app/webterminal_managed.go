package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type managedRemoteTask struct {
	dir        string
	command    string
	runner     string
	log        string
	exitCode   string
	pid        string
	marker     string
	started    string
	running    string
	donePrefix string
	lost       string
}

func (e *WebTerminalExecutor) StopManaged(task Task, target Target) error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.jumpserver == nil {
		return errors.New("jumpserver web terminal executor is not configured")
	}
	remote := newManagedRemoteTask(task.ID + "-" + target.TargetIP)
	token, err := e.jumpserver.CreateConnectionToken(target.AssetID, target.Account, "web_cli")
	if err != nil {
		return err
	}
	output, code, err := e.runCommand(token, scriptCommand(task.ID+"-"+target.TargetIP+"-stop", managedStopScript(remote)), task.ID+"-"+target.TargetIP+"-stop", 2*time.Minute)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("remote stop exited with code %d: %s", code, strings.TrimSpace(output))
	}
	return nil
}

func newManagedRemoteTask(taskID string) managedRemoteTask {
	name := "aiops_managed_" + taskIDPattern.ReplaceAllString(taskID, "_")
	dir := "/tmp/" + name
	marker := strings.ToUpper(name)
	return managedRemoteTask{
		dir:        dir,
		command:    dir + "/command.sh",
		runner:     dir + "/runner.sh",
		log:        dir + "/output.log",
		exitCode:   dir + "/exit_code",
		pid:        dir + "/pid",
		marker:     marker,
		started:    "__" + marker + "_STARTED__",
		running:    "__" + marker + "_RUNNING__",
		donePrefix: "__" + marker + "_DONE__:",
		lost:       "__" + marker + "_LOST__",
	}
}

func (e *WebTerminalExecutor) runManagedCommand(ctx context.Context, target Target, command, taskID string, timeout time.Duration, onProgress func(string)) (string, int, error) {
	remote := newManagedRemoteTask(taskID)
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	deadline := time.Now().Add(timeout)

	if err := e.startManagedCommand(ctx, target, remote, command, taskID); err != nil {
		return "", 1, err
	}

	monitorAttempt := 0
	var lastConnectErr error
	for time.Now().Before(deadline) {
		monitorAttempt++
		if ctx.Err() != nil {
			return "", 1, ctx.Err()
		}
		token, err := e.jumpserver.CreateConnectionToken(target.AssetID, target.Account, "web_cli")
		if err != nil {
			if isRetryableConnectionError(err) {
				lastConnectErr = err
				if !sleepUntilDeadline(deadline, reconnectDelay(monitorAttempt)) {
					break
				}
				continue
			}
			return "", 2, err
		}
		remaining := time.Until(deadline)
		output, code, runErr := e.runCommandWithProgressContext(
			ctx,
			token,
			managedMonitorCommand(remote),
			fmt.Sprintf("%s-monitor-%d", taskID, monitorAttempt),
			remaining,
			func(value string) {
				if onProgress != nil {
					onProgress(managedProgressOutput(value, remote))
				}
			},
		)
		state, remoteCode := parseManagedMonitorOutput(output, remote)
		switch state {
		case "done":
			logOutput, fetchErr := e.fetchManagedLog(target, remote, taskID)
			if fetchErr != nil {
				return logOutput, remoteCode, fetchErr
			}
			e.cleanupManagedTask(target, remote, taskID)
			return logOutput, remoteCode, nil
		case "lost":
			logOutput, fetchErr := e.fetchManagedLog(target, remote, taskID)
			if fetchErr != nil {
				return logOutput, 1, fetchErr
			}
			return logOutput, 1, errors.New("managed remote command exited without recording an exit code")
		}
		if ctx.Err() != nil {
			return "", 1, ctx.Err()
		}
		if runErr == nil {
			return output, code, fmt.Errorf("managed remote monitor ended without a terminal state")
		}
		if !isRetryableConnectionError(runErr) {
			if time.Now().After(deadline) {
				break
			}
			return output, code, runErr
		}
		lastConnectErr = runErr
		if !sleepUntilDeadline(deadline, reconnectDelay(monitorAttempt)) {
			break
		}
	}
	if lastConnectErr != nil {
		return "", 1, fmt.Errorf("managed remote command monitoring timed out after repeated connection failures: %w", lastConnectErr)
	}
	return "", 1, fmt.Errorf("managed remote command timeout after %s", timeout)
}

func (e *WebTerminalExecutor) startManagedCommand(ctx context.Context, target Target, remote managedRemoteTask, command, taskID string) error {
	startCommand := managedStartCommand(remote, command)
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		token, err := e.jumpserver.CreateConnectionToken(target.AssetID, target.Account, "web_cli")
		if err != nil {
			lastErr = err
			if !isRetryableConnectionError(err) {
				return err
			}
			time.Sleep(reconnectDelay(attempt))
			continue
		}
		output, code, runErr := e.runCommandContext(
			ctx,
			token,
			startCommand,
			fmt.Sprintf("%s-start-%d", taskID, attempt),
			2*time.Minute,
		)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if strings.Contains(output, remote.started) ||
			strings.Contains(output, remote.running) ||
			strings.Contains(output, remote.donePrefix) {
			return nil
		}
		if runErr == nil {
			return fmt.Errorf("managed remote command start failed with exit code %d: %s", code, strings.TrimSpace(output))
		}
		lastErr = runErr
		if !isRetryableConnectionError(runErr) {
			return runErr
		}
		time.Sleep(reconnectDelay(attempt))
	}
	return fmt.Errorf("managed remote command start could not be confirmed after reconnects: %w", lastErr)
}

func (e *WebTerminalExecutor) fetchManagedLog(target Target, remote managedRemoteTask, taskID string) (string, error) {
	command := "if [ -f " + shellQuote(remote.log) + " ]; then cat -- " + shellQuote(remote.log) + "; fi"
	var lastOutput string
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		token, err := e.jumpserver.CreateConnectionToken(target.AssetID, target.Account, "web_cli")
		if err != nil {
			lastErr = err
			if !isRetryableConnectionError(err) {
				return lastOutput, err
			}
			time.Sleep(reconnectDelay(attempt))
			continue
		}
		output, code, runErr := e.runCommand(
			token,
			command,
			fmt.Sprintf("%s-log-%d", taskID, attempt),
			3*time.Minute,
		)
		lastOutput = output
		if runErr == nil && code == 0 {
			return output, nil
		}
		if runErr == nil {
			return output, fmt.Errorf("managed remote log read failed with exit code %d", code)
		}
		lastErr = runErr
		if !isRetryableConnectionError(runErr) {
			return output, runErr
		}
		time.Sleep(reconnectDelay(attempt))
	}
	return lastOutput, fmt.Errorf("managed remote log read failed after reconnects: %w", lastErr)
}

func (e *WebTerminalExecutor) cleanupManagedTask(target Target, remote managedRemoteTask, taskID string) {
	token, err := e.jumpserver.CreateConnectionToken(target.AssetID, target.Account, "web_cli")
	if err != nil {
		return
	}
	command := managedCleanupCommand(remote)
	_, _, _ = e.runCommand(token, command, taskID+"-cleanup", time.Minute)
}

func managedCleanupCommand(remote managedRemoteTask) string {
	return "rm -rf -- " + shellQuote(remote.dir)
}

func managedStopScript(remote managedRemoteTask) string {
	return `set -uo pipefail
managed_dir=` + shellQuote(remote.dir) + `
managed_pid_file=` + shellQuote(remote.pid) + `
managed_runner=` + shellQuote(remote.runner) + `
managed_state=not-running
if [ -s "$managed_pid_file" ]; then
  managed_pid=$(cat "$managed_pid_file" 2>/dev/null || true)
  if [ -n "$managed_pid" ] && [ "$(sed 's/^.*) //' "/proc/$managed_pid/stat" 2>/dev/null | awk '{print $1}')" != Z ] && [ -e "/proc/$managed_pid" ]; then
    if tr '\0' ' ' < "/proc/$managed_pid/cmdline" 2>/dev/null | grep -Fq -- "$managed_runner"; then
      managed_stat=$(sed 's/^.*) //' "/proc/$managed_pid/stat" 2>/dev/null || true)
      managed_own=$(sed 's/^.*) //' /proc/self/stat 2>/dev/null || true)
      managed_pgid=$(printf '%s\n' "$managed_stat" | awk '{print $3}')
      managed_own_pgid=$(printf '%s\n' "$managed_own" | awk '{print $3}')
      managed_state=unverified
      if [ -n "$managed_stat" ] && [ -n "$managed_own" ] && [ "$managed_pgid" -gt 1 ] 2>/dev/null && [ "$managed_pgid" != "$managed_own_pgid" ]; then
        kill -TERM -- "-$managed_pgid" 2>/dev/null || true
        managed_wait=0
        while [ "$managed_wait" -lt 10 ]; do
          if [ ! -e "/proc/$managed_pid" ] || [ "$(sed 's/^.*) //' "/proc/$managed_pid/stat" 2>/dev/null | awk '{print $1}')" = Z ]; then
            break
          fi
          sleep 1
          managed_wait=$((managed_wait + 1))
        done
        managed_state=terminated
        if [ -e "/proc/$managed_pid" ] && [ "$(sed 's/^.*) //' "/proc/$managed_pid/stat" 2>/dev/null | awk '{print $1}')" != Z ]; then
          kill -KILL -- "-$managed_pgid" 2>/dev/null || true
          managed_state=killed
        fi
      fi
    else
      managed_state=unverified
    fi
  fi
fi
if [ "$managed_state" != unverified ]; then
  rm -rf -- "$managed_dir"
fi
printf '[stop] remote deployment process: %s\n' "$managed_state"
[ "$managed_state" != unverified ]
`
}

func managedStartCommand(remote managedRemoteTask, command string) string {
	commandBytes := []byte("#!/usr/bin/env bash\n" + command + "\n")
	commandSum := sha256.Sum256(commandBytes)
	commandPayload := appendBase64Payload(
		shellQuote(remote.command+".b64"),
		commandBytes,
		"  ",
	)
	runnerScript := strings.Join([]string{
		"#!/usr/bin/env bash",
		"set +e",
		"bash " + shellQuote(remote.command) + " >" + shellQuote(remote.log) + " 2>&1",
		"rc=$?",
		"printf '%s\\n' \"$rc\" >" + shellQuote(remote.exitCode+".tmp"),
		"mv -f " + shellQuote(remote.exitCode+".tmp") + " " + shellQuote(remote.exitCode),
		"rm -f -- " + shellQuote(remote.command) + " " + shellQuote(remote.command+".b64"),
		"rm -f -- " + shellQuote(remote.runner+".b64"),
	}, "\n") + "\n"
	runnerBytes := []byte(runnerScript)
	runnerSum := sha256.Sum256(runnerBytes)
	runnerPayload := appendBase64Payload(shellQuote(remote.runner+".b64"), runnerBytes, "  ")

	return strings.Join([]string{
		"managed_dir=" + shellQuote(remote.dir),
		"mkdir -p \"$managed_dir\"",
		"chmod 700 \"$managed_dir\"",
		"umask 077",
		"if [ -f " + shellQuote(remote.exitCode) + " ]; then",
		"  printf '%s%s\\n' " + shellQuote(remote.donePrefix) + " \"$(cat " + shellQuote(remote.exitCode) + ")\"",
		"elif [ -s " + shellQuote(remote.pid) + " ] && kill -0 \"$(cat " + shellQuote(remote.pid) + ")\" 2>/dev/null; then",
		"  printf '%s\\n' " + shellQuote(remote.running),
		"else",
		"  rm -f -- " + shellQuote(remote.exitCode) + " " + shellQuote(remote.exitCode+".tmp") + " " + shellQuote(remote.log),
		commandPayload,
		"  base64 -d " + shellQuote(remote.command+".b64") + " > " + shellQuote(remote.command),
		"  command_size=$(wc -c < " + shellQuote(remote.command) + ")",
		"  if [ \"$command_size\" -ne " + strconv.Itoa(len(commandBytes)) + " ]; then echo '[error] managed command transfer size mismatch' >&2; exit 1; fi",
		"  if command -v sha256sum >/dev/null 2>&1; then",
		"    command_sha256=$(sha256sum " + shellQuote(remote.command) + " | awk '{print $1}')",
		"    if [ \"$command_sha256\" != " + shellQuote(hex.EncodeToString(commandSum[:])) + " ]; then echo '[error] managed command transfer checksum mismatch' >&2; exit 1; fi",
		"  fi",
		"  if ! bash -n " + shellQuote(remote.command) + "; then echo '[error] managed command syntax validation failed' >&2; exit 1; fi",
		runnerPayload,
		"  base64 -d " + shellQuote(remote.runner+".b64") + " > " + shellQuote(remote.runner),
		"  runner_size=$(wc -c < " + shellQuote(remote.runner) + ")",
		"  if [ \"$runner_size\" -ne " + strconv.Itoa(len(runnerBytes)) + " ]; then echo '[error] managed runner transfer size mismatch' >&2; exit 1; fi",
		"  if command -v sha256sum >/dev/null 2>&1; then",
		"    runner_sha256=$(sha256sum " + shellQuote(remote.runner) + " | awk '{print $1}')",
		"    if [ \"$runner_sha256\" != " + shellQuote(hex.EncodeToString(runnerSum[:])) + " ]; then echo '[error] managed runner transfer checksum mismatch' >&2; exit 1; fi",
		"  fi",
		"  if ! bash -n " + shellQuote(remote.runner) + "; then echo '[error] managed runner syntax validation failed' >&2; exit 1; fi",
		"  chmod 700 " + shellQuote(remote.command) + " " + shellQuote(remote.runner),
		"  nohup bash " + shellQuote(remote.runner) + " </dev/null >/dev/null 2>&1 &",
		"  printf '%s\\n' \"$!\" > " + shellQuote(remote.pid),
		"  printf '%s\\n' " + shellQuote(remote.started),
		"fi",
	}, "\n")
}

func managedMonitorCommand(remote managedRemoteTask) string {
	return strings.Join([]string{
		"log_offset=0",
		"while true; do",
		"  if [ -f " + shellQuote(remote.log) + " ]; then",
		"    log_size=$(wc -c < " + shellQuote(remote.log) + " 2>/dev/null || echo 0)",
		"    if [ \"$log_size\" -gt \"$log_offset\" ] 2>/dev/null; then",
		"      if [ $((log_size - log_offset)) -gt 131072 ]; then log_offset=$((log_size - 131072)); fi",
		"      tail -c +$((log_offset + 1)) " + shellQuote(remote.log) + " 2>/dev/null || true",
		"      log_offset=$log_size",
		"    fi",
		"  fi",
		"  if [ -f " + shellQuote(remote.exitCode) + " ]; then",
		"    printf '%s%s\\n' " + shellQuote(remote.donePrefix) + " \"$(cat " + shellQuote(remote.exitCode) + ")\"",
		"    break",
		"  fi",
		"  if [ ! -s " + shellQuote(remote.pid) + " ] || ! kill -0 \"$(cat " + shellQuote(remote.pid) + ")\" 2>/dev/null; then",
		"    printf '%s\\n' " + shellQuote(remote.lost),
		"    exit 4",
		"  fi",
		"  printf '%s\\n' " + shellQuote(remote.running),
		"  sleep 2",
		"done",
	}, "\n")
}

func managedProgressOutput(output string, remote managedRemoteTask) string {
	lines := strings.Split(output, "\n")
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.Contains(line, remote.running) ||
			strings.Contains(line, remote.donePrefix) ||
			strings.Contains(line, remote.lost) {
			continue
		}
		filtered = append(filtered, line)
	}
	return strings.TrimSpace(strings.Join(filtered, "\n"))
}

func parseManagedMonitorOutput(output string, remote managedRemoteTask) (string, int) {
	if idx := strings.LastIndex(output, remote.donePrefix); idx >= 0 {
		value := output[idx+len(remote.donePrefix):]
		value = strings.TrimSpace(strings.SplitN(value, "\n", 2)[0])
		if code, err := strconv.Atoi(value); err == nil {
			return "done", code
		}
	}
	if strings.Contains(output, remote.lost) {
		return "lost", 1
	}
	if strings.Contains(output, remote.running) {
		return "running", 0
	}
	return "unknown", 0
}

func isRetryableConnectionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary()) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "web terminal closed") ||
		strings.Contains(message, "i/o timeout") ||
		strings.Contains(message, "connection timed out") ||
		strings.Contains(message, "connection refused") ||
		strings.Contains(message, "connection reset by peer") ||
		strings.Contains(message, "use of closed network connection") ||
		strings.Contains(message, "temporary failure in name resolution") ||
		strings.Contains(message, "no such host")
}

func reconnectDelay(attempt int) time.Duration {
	switch {
	case attempt <= 1:
		return time.Second
	case attempt == 2:
		return 2 * time.Second
	default:
		return 5 * time.Second
	}
}

func sleepUntilDeadline(deadline time.Time, delay time.Duration) bool {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return false
	}
	if delay > remaining {
		delay = remaining
	}
	time.Sleep(delay)
	return time.Now().Before(deadline)
}
