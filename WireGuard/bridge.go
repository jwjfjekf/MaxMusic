package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"net"
	"os"
	"sync"
	"unsafe"
)

var (
	bridgeMu sync.Mutex
	current  *Engine
)

func cString(v any) *C.char {
	b, err := json.Marshal(v)
	if err != nil {
		return C.CString(`{"ok":false,"error":"internal error"}`)
	}
	return C.CString(string(b))
}

//export YTMUWGInspect
func YTMUWGInspect(text *C.char) *C.char {
	p, err := ParseProfile(C.GoString(text))
	if err != nil {
		return cString(map[string]any{"ok": false, "error": err.Error()})
	}
	summary := p.Summary()
	summary["ok"] = true
	return cString(summary)
}

//export YTMUWGStart
func YTMUWGStart(text, user, pass *C.char, listenerFD C.int, port C.int) C.int {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	var listener net.Listener
	if listenerFD >= 0 {
		file := os.NewFile(uintptr(listenerFD), "ytmu-wireguard-local-proxy")
		l, err := net.FileListener(file)
		file.Close()
		if err != nil {
			return -1
		}
		listener = l
	}
	if current != nil {
		if listener != nil {
			listener.Close()
		}
		return C.int(current.Port())
	}
	p, err := ParseProfile(C.GoString(text))
	if err != nil {
		if listener != nil {
			listener.Close()
		}
		return -1
	}
	e, err := StartEngine(p, C.GoString(user), C.GoString(pass), EngineOptions{Listener: listener, Port: int(port)})
	if err != nil {
		if listener != nil {
			listener.Close()
		}
		return -1
	}
	current = e
	return C.int(e.Port())
}

//export YTMUWGRebind
func YTMUWGRebind() C.int {
	bridgeMu.Lock()
	e := current
	bridgeMu.Unlock()
	if e == nil {
		return -1
	}
	if e.Rebind() != nil {
		return 1
	}
	return 0
}

//export YTMUWGFree
func YTMUWGFree(p *C.char) { C.free(unsafe.Pointer(p)) }

func main() {}
