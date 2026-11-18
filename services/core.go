package services

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"time"
	"unsafe"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"

	"github.com/sagernet/sing-box/experimental/clashapi/trafficontrol"

	xray_core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	_ "github.com/xtls/xray-core/main/distro/all"
)

type CoreService struct {
	mu             sync.Mutex
	ConfigContent  []byte
	instance       *box.Box            // Singbox instance
	xrayInstance   *xray_core.Instance // Xray instance
	cancel         context.CancelFunc
	TrafficManager *trafficontrol.Manager
	CurrentEngine  string // "singbox" or "xray"
	UserLimits     map[string]uint64
	tracker        *StatisticsTracker
	XrayStats      stats.Manager
	primaryServer  map[string]interface{}
	homeServer     map[string]interface{}
	publicKey      string
	degraded       bool
	xrayUsers      map[uint]string
	traffic        map[uint]xrayTraffic
	lastFlush      time.Time
}

var (
	coreInstance *CoreService
	coreOnce     sync.Once
)

func NewCoreService() *CoreService {
	coreOnce.Do(func() {
		coreInstance = &CoreService{
			CurrentEngine: "singbox",
		}
	})
	return coreInstance
}

func (c *CoreService) killLocked(clearState bool) {
	if c.cancel != nil {
		c.cancel()
		c.cancel = nil
	}
	if c.instance != nil {
		c.instance.Close()
		c.instance = nil
	}
	if c.xrayInstance != nil {
		c.xrayInstance.Close()
		c.xrayInstance = nil
	}
	c.tracker = nil
	c.TrafficManager = nil
	c.XrayStats = nil
	if clearState {
		c.install(&CoreService{CurrentEngine: "singbox"})
	}
}

func (c *CoreService) startPrepared(coreConfig *xray_core.Config) error {
	if len(c.ConfigContent) == 0 {
		return nil
	}
	if c.CurrentEngine == "xray" {
		instance, err := xray_core.New(coreConfig)
		if err != nil {
			return &startError{cause: err}
		}

		c.tracker = NewStatisticsTracker(nil, nil, c.UserLimits)
		if err := attachXrayDispatcher(instance, c.tracker); err != nil {
			_ = instance.Close()
			return &startError{cause: err}
		}
		c.XrayStats, _ = instance.GetFeature(stats.ManagerType()).(stats.Manager)

		if err := instance.Start(); err != nil {
			_ = instance.Close()
			c.XrayStats = nil
			return &startError{cause: err}
		}

		c.xrayInstance = instance
		c.TrafficManager = nil // Xray internal traffic tracking used via StatisticsTracker/XrayUserTraffic

		return nil
	}

	// Singbox Start
	ctx, cancel := context.WithCancel(context.Background())
	ctx = include.Context(ctx)
	c.cancel = cancel

	var options option.Options
	if err := options.UnmarshalJSONContext(ctx, c.ConfigContent); err != nil {
		cancel()
		return &startError{cause: err}
	}

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: options,
	})
	if err != nil {
		cancel()
		return err
	}
	c.instance = instance

	c.TrafficManager = trafficontrol.NewManager()
	tracker := NewStatisticsTracker(c.TrafficManager, instance.Outbound(), c.UserLimits)
	c.tracker = tracker
	instance.Router().AppendTracker(tracker)

	if err := instance.Start(); err != nil {
		c.killLocked(false)
		return err
	}

	return nil
}

// Pinned Xray workers cache the dispatcher during New, before Start opens the
// listeners. Replace just that field; Xray's registered default dispatcher must
// retain its concrete type for Xray's mux implementation.
func attachXrayDispatcher(instance *xray_core.Instance, tracker *StatisticsTracker) error {
	manager, ok := instance.GetFeature(inbound.ManagerType()).(inbound.Manager)
	dispatcher, dispatchOK := instance.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	if !ok || !dispatchOK {
		return errors.New("Xray inbound manager or dispatcher is missing")
	}
	wrapper := reflect.ValueOf(NewXrayDispatcher(dispatcher, tracker))
	for _, handler := range manager.ListHandlers(context.Background()) {
		workers := reflect.Indirect(reflect.ValueOf(handler)).FieldByName("workers")
		if !workers.IsValid() || workers.Kind() != reflect.Slice || workers.Len() == 0 {
			return errors.New("unsupported Xray inbound worker layout")
		}
		for i := range workers.Len() {
			worker := reflect.Indirect(workers.Index(i).Elem())
			field := worker.FieldByName("dispatcher")
			if !field.IsValid() || !field.CanAddr() || !wrapper.Type().AssignableTo(field.Type()) {
				return errors.New("unsupported Xray worker dispatcher")
			}
			reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(wrapper)
		}
	}
	return nil
}
