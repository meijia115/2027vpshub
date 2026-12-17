package ctl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// Executor executes one allowlisted privileged verb. If postSend is non-nil,
// the server executes it only after flushing and closing the client response
// (for example, restarting vpshub.service after replying).
type Executor interface {
	Execute(ctx context.Context, verb string, params json.RawMessage) (data any, postSend func(), err error)
}

// AdoptSystemdSocket adopts fd 3 passed by systemd socket activation (Accept=false).
func AdoptSystemdSocket() (net.Listener, error) {
	fds, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || fds < 1 {
		return nil, errors.New("未检测到 systemd LISTEN_FDS；请通过 vpshub-ctl.socket 启动或传入 --socket")
	}
	f := os.NewFile(3, "systemd-ctl-socket")
	if f == nil {
		return nil, errors.New("无法打开 systemd 传递的套接字描述符")
	}
	ln, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("接管 systemd 套接字失败：%w", err)
	}
	return ln, nil
}

// ServeListener accepts JSON-line RPC requests until ctx is cancelled or the
// listener has been idle for idleTimeout (when idleTimeout > 0).
func ServeListener(ctx context.Context, ln net.Listener, exec Executor, idleTimeout time.Duration, allowCurrentUID bool) error {
	if ln == nil || exec == nil {
		return errors.New("nil listener or executor")
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var postHooks []func()

	lastActive := time.Now()
	updateActive := func() {
		mu.Lock()
		lastActive = time.Now()
		mu.Unlock()
	}

	if idleTimeout > 0 {
		go func() {
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					_ = ln.Close()
					return
				case <-ticker.C:
					mu.Lock()
					idle := time.Since(lastActive)
					mu.Unlock()
					if idle >= idleTimeout {
						_ = ln.Close()
						return
					}
				}
			}
		}()
	} else {
		go func() {
			<-ctx.Done()
			_ = ln.Close()
		}()
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			continue
		}
		updateActive()
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			hook := handleConn(ctx, c, exec, allowCurrentUID)
			if hook != nil {
				mu.Lock()
				postHooks = append(postHooks, hook)
				mu.Unlock()
			}
			updateActive()
		}(conn)
	}
	wg.Wait()
	for _, hook := range postHooks {
		hook()
	}
	return nil
}

func handleConn(ctx context.Context, conn net.Conn, exec Executor, allowCurrentUID bool) func() {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := verifyPeerCred(conn, allowCurrentUID); err != nil {
		writeResp(conn, Response{OK: false, Error: "权限校验失败：" + err.Error()})
		return nil
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		writeResp(conn, Response{OK: false, Error: "读取控制请求失败"})
		return nil
	}
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		writeResp(conn, Response{OK: false, Error: "控制请求 JSON 格式无效"})
		return nil
	}
	data, postHook, err := exec.Execute(ctx, req.Verb, req.Params)
	if err != nil {
		writeResp(conn, Response{OK: false, Error: err.Error()})
		return nil
	}
	var raw json.RawMessage
	if data != nil {
		encoded, err := json.Marshal(data)
		if err != nil {
			writeResp(conn, Response{OK: false, Error: "编码控制响应失败"})
			return nil
		}
		raw = encoded
	}
	writeResp(conn, Response{OK: true, Data: raw})
	return postHook
}

func writeResp(conn net.Conn, resp Response) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = conn.Write(b)
}
