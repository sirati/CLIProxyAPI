package kvstore

import (
	"errors"
	"fmt"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"go.etcd.io/bbolt"
)

var (
	controllerMu sync.RWMutex
	homeProvider func() (KVClient, bool, error)
	localEnabled bool
	localStore   *BoltStore
	localPath    string
	localConfig  boltStoreConfig
	localOpts    []BoltStoreOption
	localErr     error
	// localWaiting is set while another process holds the database file,
	// usually the one this process took over from. Callers get in-memory
	// storage until a background retry opens the file.
	localWaiting bool
	// localGen ends a background retry once the store is reconfigured.
	localGen          uint64
	localRetryDones   []chan struct{}
	openBoltStoreFunc = func(path string, opts ...BoltStoreOption) (*BoltStore, error) {
		return openBoltStore(path, localOpenTimeout, opts...)
	}
)

// Opening waits briefly for the file lock. A lock held longer, for example by
// a predecessor that is still draining, is retried in the background.
var (
	localOpenTimeout  = 200 * time.Millisecond
	localRetryTimeout = time.Second
)

// RegisterHomeProvider installs the Home KV lookup and returns the previous one.
func RegisterHomeProvider(fn func() (KVClient, bool, error)) func() (KVClient, bool, error) {
	controllerMu.Lock()
	previous := homeProvider
	homeProvider = fn
	controllerMu.Unlock()
	return previous
}

// ConfigureLocal enables, reconfigures, or disables the local bbolt-backed KV store.
func ConfigureLocal(enabled bool, rawPath string, opts ...BoltStoreOption) error {
	if !enabled {
		return ShutdownLocal()
	}

	controllerMu.Lock()
	defer controllerMu.Unlock()

	desiredConfig := resolveBoltStoreConfig(opts...)

	resolvedPath, errResolve := ResolvePath(rawPath)
	if errResolve != nil {
		if localStore != nil {
			if errClose := localStore.Close(); errClose != nil {
				log.Errorf("local kv store close failed: %v", errClose)
			}
			localStore = nil
			localPath = ""
			localConfig = boltStoreConfig{}
			localOpts = nil
		}
		localGen++
		localWaiting = false
		localEnabled = true
		localErr = errResolve
		log.Errorf("local kv store resolve path failed: %v", errResolve)
		return errResolve
	}

	if (localStore != nil || localWaiting) && localPath == resolvedPath && localConfig == desiredConfig && localErr == nil {
		localEnabled = true
		return nil
	}

	samePathReconfigure := localStore != nil && localPath == resolvedPath && localErr == nil
	prevConfig := localConfig
	prevOpts := localOpts

	if localStore != nil {
		if errClose := localStore.Close(); errClose != nil {
			log.Errorf("local kv store close failed: %v", errClose)
		}
		localStore = nil
		localPath = ""
		localConfig = boltStoreConfig{}
		localOpts = nil
	}
	localGen++
	localWaiting = false

	store, errOpen := openBoltStoreFunc(resolvedPath, opts...)
	if errors.Is(errOpen, bbolt.ErrTimeout) {
		copiedOpts := append([]BoltStoreOption(nil), opts...)
		localEnabled = true
		localErr = nil
		localPath = resolvedPath
		localConfig = desiredConfig
		localOpts = copiedOpts
		localWaiting = true
		done := make(chan struct{})
		compactLocalRetryDonesLocked()
		localRetryDones = append(localRetryDones, done)
		log.Warnf("local kv store %s is locked by another process; using in-memory storage until it is released", resolvedPath)
		go retryLocal(localGen, resolvedPath, localRetryTimeout, copiedOpts, done)
		return nil
	}
	if errOpen != nil {
		if samePathReconfigure {
			restored, errRestore := openBoltStoreFunc(resolvedPath, prevOpts...)
			if errRestore == nil {
				localEnabled = true
				localStore = restored
				localPath = resolvedPath
				localConfig = prevConfig
				localOpts = prevOpts
				localErr = nil
				log.Errorf("local kv store reconfigure failed (path=%s), restored previous options: %v", resolvedPath, errOpen)
				return fmt.Errorf("local kv store reconfigure failed (restored previous options): %w", errOpen)
			}
			localEnabled = true
			localErr = errors.Join(errOpen, errRestore)
			log.Errorf("local kv store reconfigure failed (path=%s) and rollback failed: %v", resolvedPath, localErr)
			return localErr
		}
		localEnabled = true
		localErr = errOpen
		log.Errorf("local kv store open failed (path=%s): %v", resolvedPath, errOpen)
		return errOpen
	}

	localEnabled = true
	localStore = store
	localPath = resolvedPath
	localConfig = desiredConfig
	localOpts = append([]BoltStoreOption(nil), opts...)
	localErr = nil
	return nil
}

// ShutdownLocal closes any open local BoltStore and resets local KV state to disabled.
func ShutdownLocal() error {
	controllerMu.Lock()
	dones, errClose := shutdownLocalLocked()
	controllerMu.Unlock()
	for _, done := range dones {
		<-done
	}
	return errClose
}

func compactLocalRetryDonesLocked() {
	if len(localRetryDones) == 0 {
		return
	}
	kept := localRetryDones[:0]
	for _, done := range localRetryDones {
		select {
		case <-done:
		default:
			kept = append(kept, done)
		}
	}
	localRetryDones = kept
}

func shutdownLocalLocked() ([]chan struct{}, error) {
	var errClose error
	if localStore != nil {
		errClose = localStore.Close()
	}
	dones := localRetryDones
	localRetryDones = nil
	localEnabled = false
	localStore = nil
	localPath = ""
	localConfig = boltStoreConfig{}
	localOpts = nil
	localErr = nil
	localWaiting = false
	localGen++
	return dones, errClose
}

// retryLocal opens a database file held by another process as soon as that
// process releases it, unless the store was reconfigured in the meantime.
func retryLocal(gen uint64, path string, lockTimeout time.Duration, opts []BoltStoreOption, done chan struct{}) {
	defer close(done)
	for {
		store, errOpen := openBoltStore(path, lockTimeout, opts...)
		controllerMu.Lock()
		if gen != localGen || !localWaiting {
			controllerMu.Unlock()
			if store != nil {
				if errClose := store.Close(); errClose != nil {
					log.Errorf("local kv store close failed: %v", errClose)
				}
			}
			return
		}
		switch {
		case errOpen == nil:
			localStore, localWaiting = store, false
			controllerMu.Unlock()
			log.Infof("local kv store %s opened after the other process released it", path)
			return
		case !errors.Is(errOpen, bbolt.ErrTimeout):
			localErr, localWaiting = errOpen, false
			controllerMu.Unlock()
			log.Errorf("local kv store open failed (path=%s): %v", path, errOpen)
			return
		}
		controllerMu.Unlock()
	}
}

// CurrentKVClient returns the active KVClient using the three-tier routing order:
//  1. Home KV when Home mode is active (never falling back to local bbolt).
//  2. Local BoltStore when server.kv-store.disabled is false.
//  3. (nil, false, nil) for default in-memory storage.
func CurrentKVClient() (KVClient, bool, error) {
	if client, homeMode, errHome := CurrentHomeKVClient(); homeMode {
		return client, true, errHome
	}

	controllerMu.RLock()
	defer controllerMu.RUnlock()

	if !localEnabled || localWaiting {
		return nil, false, nil
	}
	if localErr != nil {
		return nil, true, fmt.Errorf("local kv store unavailable: %w", localErr)
	}
	if localStore == nil {
		return nil, true, fmt.Errorf("local kv store unavailable: %w", errStoreClosed)
	}
	return localStore, true, nil
}

// CurrentHomeKVClient returns the Home backend without using a process-local store.
func CurrentHomeKVClient() (KVClient, bool, error) {
	controllerMu.RLock()
	provider := homeProvider
	controllerMu.RUnlock()

	if provider != nil {
		return provider()
	}
	return nil, false, nil
}

// LocalKVClient returns the local BoltStore client when local persistence is
// active and Home mode is not handling KV. Node-local state (such as exit-IP
// network quarantines) uses this so it persists across local restarts without
// publishing node-specific state into a shared Home KV cluster.
func LocalKVClient() (KVClient, bool) {
	controllerMu.RLock()
	provider := homeProvider
	controllerMu.RUnlock()
	if provider != nil {
		if _, homeMode, _ := provider(); homeMode {
			return nil, false
		}
	}
	controllerMu.RLock()
	defer controllerMu.RUnlock()
	if !localEnabled || localWaiting || localErr != nil || localStore == nil {
		return nil, false
	}
	return localStore, true
}
