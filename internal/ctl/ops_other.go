//go:build !linux

package ctl

import (
	"context"
	"encoding/json"
	"errors"
)

type RealExecutor struct{}

func NewRealExecutor() *RealExecutor { return &RealExecutor{} }

func (e *RealExecutor) Execute(ctx context.Context, verb string, params json.RawMessage) (any, func(), error) {
	return nil, nil, errors.New("ctl-rpc 仅支持 Linux 主机")
}

func ReadPanelListenPort() int { return 0 }
