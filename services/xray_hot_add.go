/*
File Name    : xray_hot_add.go
Description  : Adds VLESS users without replacing active listeners and outbounds.
Project Name : FreeGFW
Author       : FreeGFW contributors
Created On   : 2026-12-03
*/
package services

import (
	"context"
	"errors"
	"strings"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	"google.golang.org/protobuf/proto"
)

type vlessAddition struct {
	manager proxy.UserManager
	user    *protocol.MemoryUser
}

// Plan every addition before mutating a validator. These are detached parsed
// configs, so stripping clients touches no active state.
func planVLESSAdditions(instance *core.Instance, previous, next *core.Config) ([]vlessAddition, error) {
	if instance == nil || previous == nil || next == nil || len(previous.Inbound) != len(next.Inbound) {
		return nil, nil
	}
	manager := instance.GetFeature(inbound.ManagerType()).(inbound.Manager)
	var additions []vlessAddition
	for i, oldInbound := range previous.Inbound {
		newInbound := next.Inbound[i]
		oldConfig, err := vlessSettings(oldInbound)
		if err != nil {
			return nil, err
		}
		newConfig, err := vlessSettings(newInbound)
		if err != nil {
			return nil, err
		}
		if oldConfig == nil || newConfig == nil || oldInbound.Tag != newInbound.Tag || len(newConfig.Clients) < len(oldConfig.Clients) {
			return nil, nil
		}
		oldUsers, newUsers := oldConfig.Clients, newConfig.Clients
		oldConfig.Clients, newConfig.Clients = nil, nil
		originalOld, originalNew := oldInbound.ProxySettings, newInbound.ProxySettings
		defer func() {
			oldInbound.ProxySettings, newInbound.ProxySettings = originalOld, originalNew
		}()
		oldInbound.ProxySettings, newInbound.ProxySettings = serial.ToTypedMessage(oldConfig), serial.ToTypedMessage(newConfig)
		if !proto.Equal(oldInbound, newInbound) {
			return nil, nil
		}
		oldByEmail := make(map[string]*protocol.User, len(oldUsers))
		for _, user := range oldUsers {
			oldByEmail[strings.ToLower(user.Email)] = user
		}
		if len(oldByEmail) != len(oldUsers) {
			return nil, nil
		}
		handler, err := manager.GetHandler(context.Background(), oldInbound.Tag)
		if err != nil {
			return nil, err
		}
		getter, ok := handler.(proxy.GetInbound)
		if !ok {
			return nil, nil
		}
		hot, ok := getter.GetInbound().(proxy.UserManager)
		if !ok {
			return nil, nil
		}
		seenEmail := make(map[string]bool, len(newUsers))
		seenID := make(map[[16]byte]bool, len(newUsers))
		for _, user := range newUsers {
			key := strings.ToLower(user.Email)
			memory, err := user.ToMemoryUser()
			if err != nil {
				return nil, err
			}
			id := vless.ProcessUUID(memory.Account.(*vless.MemoryAccount).ID.UUID())
			if key == "" || seenEmail[key] || seenID[id] {
				return nil, errors.New("duplicate or empty VLESS account identity")
			}
			seenEmail[key], seenID[id] = true, true
			if prior, exists := oldByEmail[key]; exists {
				if !proto.Equal(prior, user) {
					return nil, nil
				}
				delete(oldByEmail, key)
			} else {
				additions = append(additions, vlessAddition{hot, memory})
			}
		}
		if len(oldByEmail) != 0 {
			return nil, nil
		}
	}
	if !proto.Equal(previous, next) {
		return nil, nil
	}
	return additions, nil
}

func vlessSettings(config *core.InboundHandlerConfig) (*vlessin.Config, error) {
	value, err := config.GetProxySettings().GetInstance()
	if err != nil {
		return nil, err
	}
	settings, _ := value.(*vlessin.Config)
	return settings, nil
}

func undoVLESSAdditions(additions []vlessAddition) error {
	var err error
	for i := len(additions) - 1; i >= 0; i-- {
		entry := additions[i]
		err = errors.Join(err, entry.manager.RemoveUser(context.Background(), entry.user.Email))
	}
	return err
}
