package embed

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/client/ssh"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral/manager"
	networkmapdb "github.com/netbirdio/netbird/management/internals/network_map_db"
	networkmapdbfactory "github.com/netbirdio/netbird/management/internals/network_map_db/factory"
	"github.com/netbirdio/netbird/management/internals/server/config"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	mgmt "github.com/netbirdio/netbird/management/server"
	"github.com/netbirdio/netbird/management/server/activity"
	nbauth "github.com/netbirdio/netbird/management/server/auth"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator/validator"
	"github.com/netbirdio/netbird/management/server/job"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
	sigProto "github.com/netbirdio/netbird/shared/signal/proto"
	sig "github.com/netbirdio/netbird/signal/server"
	"github.com/netbirdio/netbird/util"
)

const testSetupKey = "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"

// TestClientStartTimeoutRollback reproduces a deadlock between Engine.Start and
// Engine.Stop. The signal endpoint accepts gRPC connections but never serves the
// SignalExchange service, so Engine.Start parks in WaitStreamConnected while
// holding the engine mutex. When the Start context expires, the rollback path
// calls ConnectClient.Stop, which must not block forever acquiring that mutex.
func TestClientStartTimeoutRollback(t *testing.T) {
	mgmAddr, _ := startManagement(t, startSignal(t, false))

	wgPort := 0
	client, err := New(Options{
		DeviceName:    "embed-rollback-test",
		SetupKey:      testSetupKey,
		ManagementURL: "http://" + mgmAddr,
		WireguardPort: &wgPort,
	})
	require.NoError(t, err, "embed client creation must succeed")

	startCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	startErr := make(chan error, 1)
	go func() {
		startErr <- client.Start(startCtx)
	}()

	select {
	case err := <-startErr:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(60 * time.Second):
		t.Fatal("client.Start did not return after its context expired: Engine.Stop deadlocked against Engine.Start waiting for the signal stream")
	}
}

func TestIdentityReusedAcrossStarts(t *testing.T) {
	addr, db := startManagement(t, startSignal(t, true))
	before := peerCount(t, db)
	id, err := GenerateIdentity()
	require.NoError(t, err)
	pub, err := id.PublicKey()
	require.NoError(t, err)
	sshPub, err := ssh.GeneratePublicKey([]byte(id.SSHKey))
	require.NoError(t, err)
	seed, err := base64.StdEncoding.DecodeString(id.AuthKey)
	require.NoError(t, err)
	authPub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)

	for _, setup := range []string{testSetupKey, ""} {
		runPeer(t, addr, Options{SetupKey: setup, Identity: &id})
		p, err := db.GetPeerByPeerPubKey(t.Context(), store.LockingStrengthShare, pub)
		require.NoError(t, err)
		assert.Equal(t, before+1, peerCount(t, db), "only enrollment should create a peer")
		assert.Equal(t, string(sshPub), p.SSHKey, "stored SSH key must match the imported key")
		assert.Equal(t, base64.StdEncoding.EncodeToString(authPub), p.AuthPubKey, "stored auth key must match the imported seed")
	}
}

func TestFreshPeerWithoutIdentity(t *testing.T) {
	addr, db := startManagement(t, startSignal(t, true))
	before := peerCount(t, db)
	var previous string
	for range 2 {
		id := runPeer(t, addr, Options{SetupKey: testSetupKey})
		pub, err := id.PublicKey()
		require.NoError(t, err)
		_, err = db.GetPeerByPeerPubKey(t.Context(), store.LockingStrengthShare, pub)
		require.NoError(t, err)
		assert.NotEqual(t, previous, pub, "in-memory clients should enroll distinct keys")
		previous = pub
	}
	assert.Equal(t, before+2, peerCount(t, db), "both fresh peers should be stored")
}

func TestIdentityOnlyUnregisteredFails(t *testing.T) {
	addr, db := startManagement(t, startSignal(t, true))
	before := peerCount(t, db)
	id, err := GenerateIdentity()
	require.NoError(t, err)
	client, err := New(Options{Identity: &id, ManagementURL: "http://" + addr})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	err = client.Start(ctx)
	if err == nil {
		require.NoError(t, client.Stop(ctx))
	}
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "enrollment requires credentials")
	assert.Equal(t, before, peerCount(t, db), "failed login must not enroll a peer")
}

func peerCount(t *testing.T, db store.Store) int {
	t.Helper()
	const accountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	rows, err := db.GetAccountPeers(t.Context(), store.LockingStrengthShare, accountID, "", "", "")
	require.NoError(t, err)
	return len(rows)
}

func runPeer(t *testing.T, addr string, opts Options) Identity {
	t.Helper()
	opts.ManagementURL = "http://" + addr
	opts.WireguardPort = new(int)
	opts.DeviceName = "embed-identity-test"
	client, err := New(opts)
	require.NoError(t, err)
	id, err := client.Identity()
	require.NoError(t, err)
	if opts.Identity != nil {
		assert.True(t, id == *opts.Identity, "export must preserve all three keys")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	require.NoError(t, client.Start(ctx))
	require.NoError(t, client.Stop(ctx))
	return id
}

func startSignal(t *testing.T, register bool) string {
	t.Helper()

	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)

	s := grpc.NewServer()
	if register {
		srv, err := sig.NewServer(t.Context(), otel.Meter(""))
		require.NoError(t, err)
		sigProto.RegisterSignalExchangeServer(s, srv)
	}
	go func() {
		if err := s.Serve(lis); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(s.Stop)

	return lis.Addr().String()
}

func startManagement(t *testing.T, signalAddr string, mutate ...func(*config.Config)) (string, store.Store) {
	t.Helper()
	return startManagementAuth(t, signalAddr, nil, mutate...)
}

// startManagementAuth is startManagement with a JWT validator, for tests that
// enroll peers with a JWT or extend their session.
func startManagementAuth(t *testing.T, signalAddr string, authManager nbauth.Manager, mutate ...func(*config.Config)) (string, store.Store) {
	t.Helper()

	cfg := &config.Config{
		Stuns:      []*config.Host{},
		TURNConfig: &config.TURNConfig{},
		Relay: &config.Relay{
			Addresses:      []string{"127.0.0.1:1234"},
			CredentialsTTL: util.Duration{Duration: time.Hour},
			Secret:         "222222222222222222",
		},
		Signal: &config.Host{
			Proto: "http",
			URI:   signalAddr,
		},
		Datadir:    t.TempDir(),
		HttpConfig: nil,
	}
	for _, m := range mutate {
		m(cfg)
	}

	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)

	s := grpc.NewServer()

	testStore, cleanUp, err := store.NewTestStoreFromSQL(context.Background(), "../testdata/store.sql", cfg.Datadir)
	require.NoError(t, err)
	t.Cleanup(cleanUp)

	eventStore := &activity.InMemoryEventStore{}

	permissionsManager := permissions.NewManager(testStore)
	peerLiveness := peerlivenesstest.NewStarted(t, testStore)
	peersManager := peers.NewManager(testStore, permissionsManager, peerLiveness)
	jobManager := job.NewJobManager(nil, testStore, peersManager)

	cacheStore, err := nbcache.NewStore(context.Background(), 100*time.Millisecond, 300*time.Millisecond, 100)
	require.NoError(t, err)

	iv, err := validator.NewIntegratedValidator(context.Background(), peersManager, nil, eventStore, cacheStore)
	require.NoError(t, err)
	metrics, err := telemetry.NewDefaultAppMetrics(context.Background())
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	settingsMockManager := settings.NewMockManager(ctrl)
	settingsMockManager.EXPECT().
		GetSettings(gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&types.Settings{}, nil).
		AnyTimes()
	settingsMockManager.EXPECT().
		GetExtraSettings(gomock.Any(), gomock.Any()).
		Return(&types.ExtraSettings{}, nil).
		AnyTimes()

	groupsManager := groups.NewManagerMock()

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := mgmt.NewAccountRequestBuffer(context.Background(), testStore)

	nmapStoreConfig, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(store.GetStoreEngineFromEnv()).
		WithSqliteDataDir(cfg.Datadir).
		WithPostgresDSNFromSQLStore(testStore).
		Finish()
	require.NoError(t, err)

	nmapDbStore, err := networkmapdbfactory.NewNetworkMapDBStore(
		context.Background(),
		nmapStoreConfig,
		iv,
		settingsMockManager,
		nil,
		metrics.GetMeter(),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nmapDbStore.Store.Close() })

	networkMapController := controller.NewController(context.Background(), testStore, metrics, updateManager, requestBuffer, mgmt.MockIntegratedValidator{}, settingsMockManager, "netbird.selfhosted", manager.NewEphemeralManager(testStore, peersManager), cfg, nmapDbStore)
	accountManager, err := mgmt.BuildManager(context.Background(), cfg, testStore, networkMapController, jobManager, nil, "", eventStore, nil, false, iv, metrics, settingsMockManager, permissionsManager, false, cacheStore, peerLiveness)
	require.NoError(t, err)

	secretsManager, err := nbgrpc.NewTimeBasedAuthSecretsManager(updateManager, cfg.TURNConfig, cfg.Relay, settingsMockManager, groupsManager)
	require.NoError(t, err)

	mgmtServer, err := nbgrpc.NewServer(cfg, accountManager, settingsMockManager, jobManager, secretsManager, nil, authManager, iv, networkMapController, nil, nil)
	require.NoError(t, err)
	mgmtProto.RegisterManagementServiceServer(s, mgmtServer)

	go func() {
		if err := s.Serve(lis); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(s.Stop)

	return lis.Addr().String(), testStore
}
