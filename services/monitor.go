package services

import (
	"log"
	"time"
)

func StartMonitoring() {
	go monitorDirectly()
}

func monitorDirectly() {
	defer func() {
		if r := recover(); r != nil {
			log.Println("Recovered from monitorDirectly panic:", r)
			time.Sleep(3 * time.Second)
			go monitorDirectly()
		}
	}()

	for {
		c := NewCoreService()
		c.mu.Lock()
		isXray := c.CurrentEngine == "xray"
		xrayRunning := c.xrayInstance != nil
		c.mu.Unlock()
		if isXray && xrayRunning {
			c.monitorXrayTick()
		} else if !isXray {
			monitorSingboxLoop()
		}
		time.Sleep(1 * time.Second)
	}
}
