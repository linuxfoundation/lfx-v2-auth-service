// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/model"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/domain/port"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/auth0"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/authelia"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/cdp"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/k8s"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/mock"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/infrastructure/nats"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/provisioning"
	"github.com/linuxfoundation/lfx-v2-auth-service/internal/service/userreplica"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/constants"
	"github.com/linuxfoundation/lfx-v2-auth-service/pkg/httpclient"
)

var (
	// natsClient is the NATS client, nil until natsInit has connected. It is
	// atomic because the health server is already answering readiness checks
	// while startup sets it.
	natsClient atomic.Pointer[nats.NATSClient]

	natsDoOnce sync.Once
)

func natsInit(ctx context.Context) {

	natsDoOnce.Do(func() {
		natsURL := os.Getenv("NATS_URL")
		if natsURL == "" {
			natsURL = "nats://localhost:4222"
		}

		natsTimeout := os.Getenv("NATS_TIMEOUT")
		if natsTimeout == "" {
			natsTimeout = "10s"
		}
		natsTimeoutDuration, err := time.ParseDuration(natsTimeout)
		if err != nil {
			log.Fatalf("invalid NATS timeout duration: %v", err)
		}

		natsMaxReconnect := os.Getenv("NATS_MAX_RECONNECT")
		if natsMaxReconnect == "" {
			natsMaxReconnect = "3"
		}
		natsMaxReconnectInt, err := strconv.Atoi(natsMaxReconnect)
		if err != nil {
			log.Fatalf("invalid NATS max reconnect value %s: %v", natsMaxReconnect, err)
		}

		natsReconnectWait := os.Getenv("NATS_RECONNECT_WAIT")
		if natsReconnectWait == "" {
			natsReconnectWait = "2s"
		}
		natsReconnectWaitDuration, err := time.ParseDuration(natsReconnectWait)
		if err != nil {
			log.Fatalf("invalid NATS reconnect wait duration %s : %v", natsReconnectWait, err)
		}

		config := nats.Config{
			URL:           natsURL,
			Timeout:       natsTimeoutDuration,
			MaxReconnect:  natsMaxReconnectInt,
			ReconnectWait: natsReconnectWaitDuration,
		}

		client, errNewClient := nats.NewClient(ctx, config)
		if errNewClient != nil {
			log.Fatalf("failed to create NATS client: %v", errNewClient)
		}
		natsClient.Store(client)
	})
}

// newUserReaderWriter creates a UserReaderWriter implementation based on the environment variable.
// Set USER_REPOSITORY_TYPE to "mock" to explicitly use mock, or "auth0" to use Auth0.
func newUserReaderWriter(ctx context.Context) port.UserReaderWriter {

	userRepositoryType := os.Getenv(constants.UserRepositoryTypeEnvKey)
	if userRepositoryType == "" {
		userRepositoryType = constants.UserRepositoryTypeMock // default to mock when not set
	}

	switch userRepositoryType {
	case constants.UserRepositoryTypeMock:
		slog.DebugContext(ctx, "using mock user repository implementation")
		return mock.NewUserReaderWriter(ctx)
	case constants.UserRepositoryTypeAuth0:

		// Load Auth0 configuration from environment variables
		auth0Tenant := os.Getenv(constants.Auth0TenantEnvKey)
		auth0Domain := os.Getenv(constants.Auth0DomainEnvKey)

		slog.DebugContext(ctx, "using Auth0 user repository implementation",
			"tenant", auth0Tenant,
			"domain", auth0Domain,
		)

		if auth0Domain == "" {
			// Default to tenant.auth0.com if domain is not explicitly set
			auth0Domain = fmt.Sprintf("%s.auth0.com", auth0Tenant)
		}

		auth0Config := auth0.Config{
			Tenant:                 auth0Tenant,
			Domain:                 auth0Domain,
			LFXProfileClientID:     os.Getenv(constants.Auth0LFXProfileClientIDEnvKey),
			LFXProfileClientSecret: os.Getenv(constants.Auth0LFXProfileClientSecretEnvKey),
			LFXOneClientID:         os.Getenv(constants.Auth0LFXOneClientIDEnvKey),
		}

		slog.DebugContext(ctx, "Auth0 client initialized with M2M token support",
			"tenant", auth0Tenant,
			"domain", auth0Domain,
		)

		userReaderWriter, err := auth0.NewUserReaderWriter(ctx, httpclient.DefaultConfig(), auth0Config)
		if err != nil {
			log.Fatalf("failed to create Auth0 user reader writer: %v", err)
		}

		return userReaderWriter
	case constants.UserRepositoryTypeAuthelia:
		// Initialize NATS client first for Authelia NATS storage
		natsInit(ctx)

		// Load Authelia configuration from environment variables
		configMapName := os.Getenv(constants.AutheliaConfigMapNameEnvKey)
		if configMapName == "" {
			configMapName = "authelia-users"
		}
		configMapNamespace := os.Getenv(constants.AutheliaConfigMapNamespaceEnvKey)
		if configMapNamespace == "" {
			configMapNamespace = "lfx"
		}

		daemonSetName := os.Getenv(constants.AutheliaDaemonSetNameEnvKey)
		if daemonSetName == "" {
			daemonSetName = "lfx-platform-authelia"
		}

		secretName := os.Getenv(constants.AutheliaSecretNameEnvKey)
		if secretName == "" {
			secretName = "authelia-users"
		}

		oidcUserInfoURL := os.Getenv(constants.AutheliaOIDCUserInfoURLEnvKey)
		if oidcUserInfoURL == "" {
			oidcUserInfoURL = "https://auth.k8s.orb.local/api/oidc/userinfo"
		}

		config := map[string]string{
			"configmap-name":    configMapName,
			"namespace":         configMapNamespace,
			"daemon-set-name":   daemonSetName,
			"secret-name":       secretName,
			"oidc-userinfo-url": oidcUserInfoURL,
		}

		// Create Authelia user repository with NATS client for storage
		userWriter, err := authelia.NewUserReaderWriter(ctx, config, getNATSClient())
		if err != nil {
			log.Fatalf("failed to create Authelia user repository: %v", err)
		}
		return userWriter
	default:
		log.Fatalf("unsupported user repository type: %s", userRepositoryType)
		return nil // This will never be reached due to log.Fatalf, but satisfies the linter
	}
}

// provisioningAuth0Timeout bounds a single Auth0 Management API call made on
// the consumer path. It matches httpclient.DefaultConfig.
const provisioningAuth0Timeout = 30 * time.Second

// provisioningBucketRetryWait spaces out retries while the offset bucket's
// JetStream CR is still reconciling.
const provisioningBucketRetryWait = 10 * time.Second

// newProvisioningOrchestrator wires the CDP provisioning flow.
//
// It returns nil when the CDP configuration is absent, which leaves
// provisioning off. The consumer then starts only if there is a user replica to
// feed.
func newProvisioningOrchestrator(ctx context.Context) provisioning.Orchestrator {
	cdpBaseURL := os.Getenv(constants.CDPBaseURLEnvKey)
	cdpAudience := os.Getenv(constants.CDPAudienceEnvKey)
	if cdpBaseURL == "" || cdpAudience == "" {
		// Only reachable once the operator asked for the consumer, so this is
		// a misconfiguration rather than the ordinary disabled state: the pod
		// still goes Ready with provisioning silently off, and the log line is
		// the only place that says so.
		slog.ErrorContext(ctx, "the Auth0 events consumer is enabled but CDP is not configured, provisioning will not run",
			"has_base_url", cdpBaseURL != "",
			"has_audience", cdpAudience != "",
		)
		return nil
	}

	auth0Config, err := newProvisioningAuth0Config(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "failed to configure Auth0 for CDP provisioning, provisioning will not run", "error", err)
		return nil
	}

	cdpTokenManager, err := auth0.NewM2MTokenManagerForAudience(ctx, auth0Config, cdpAudience)
	if err != nil {
		slog.ErrorContext(ctx, "failed to create CDP M2M token manager", "error", err)
		return nil
	}

	cdpClient := cdp.NewClient(cdp.Config{
		BaseURL:      strings.TrimSuffix(cdpBaseURL, "/"),
		TokenManager: cdpTokenManager,
	})

	slog.DebugContext(ctx, "CDP provisioning initialized", "cdp_base_url", cdpBaseURL)

	// Retries stay off because the shared client cannot replay a request body.
	// The timeout is not optional though: the consumer processes one event at a
	// time while holding the lease, so an Auth0 call that never returns stops
	// the only reader of the stream, and the per-event attempt ceiling never
	// fires because the attempt never ends.
	metadataStore, err := auth0.NewCDPMetadataWriter(httpclient.Config{
		Timeout:    provisioningAuth0Timeout,
		MaxRetries: 0,
	}, auth0Config)
	if err != nil {
		slog.ErrorContext(ctx, "failed to create the CDP metadata writer", "error", err)
		return nil
	}

	return provisioning.NewOrchestrator(
		provisioning.WithCDPClient(cdpClient),
		provisioning.WithMetadataStore(metadataStore),
	)
}

// newProvisioningAuth0Config resolves the Auth0 tenant and mints the
// Management API token manager the events consumer and CDP provisioning share.
// The caller logs the error, because only it knows which of them stops.
//
// The Management API and the CDP public API are different audiences, so each
// gets its own token manager and its own cache.
func newProvisioningAuth0Config(ctx context.Context) (auth0.Config, error) {
	auth0Tenant := os.Getenv(constants.Auth0TenantEnvKey)
	auth0Domain := os.Getenv(constants.Auth0DomainEnvKey)
	if auth0Domain == "" {
		if auth0Tenant == "" {
			return auth0.Config{}, errors.New("an Auth0 tenant or domain is required")
		}
		auth0Domain = fmt.Sprintf("%s.auth0.com", auth0Tenant)
	}

	config := auth0.Config{
		Tenant: auth0Tenant,
		Domain: auth0Domain,
	}

	tokenManager, err := auth0.NewM2MTokenManager(ctx, config)
	if err != nil {
		return auth0.Config{}, fmt.Errorf("create the Auth0 M2M token manager: %w", err)
	}
	config.M2MTokenManager = tokenManager

	return config, nil
}

// newEmailVerifiedAnnouncer wires the user_email_verified publisher. It returns
// nil, which leaves the event unpublished, when it cannot be built.
//
// Retries stay off and the timeout matches the provisioning writer's, for the
// same reason: the consumer handles one event at a time while holding the lease.
func newEmailVerifiedAnnouncer(ctx context.Context, auth0Config auth0.Config) provisioning.Announcer {
	store, err := auth0.NewUserAnnouncementStore(httpclient.Config{
		Timeout:    provisioningAuth0Timeout,
		MaxRetries: 0,
	}, auth0Config)
	if err != nil {
		slog.ErrorContext(ctx, "failed to create the announcement store, user_email_verified will not be published", "error", err)
		return nil
	}

	announcer, err := provisioning.NewAnnouncer(store, getNATSClient())
	if err != nil {
		slog.ErrorContext(ctx, "failed to create the email verified announcer, user_email_verified will not be published", "error", err)
		return nil
	}
	return announcer
}

// logEventsConsumerFailure logs why the Auth0 events consumer is not running.
// When a user replica depends on it the message says so, because the service
// stays up and the replica silently goes stale.
func logEventsConsumerFailure(ctx context.Context, replicaAttached bool, msg string, err error) {
	if replicaAttached {
		msg += ", the user replica will not receive Auth0 events"
	}
	slog.ErrorContext(ctx, msg, "error", err)
}

// startEventsConsumer reads the Auth0 events stream on one replica. It keeps
// the user replica current when there is one, and also provisions CDP members
// when PROVISIONING_CONSUMER_ENABLED is true. Without either it does not start.
//
// The stream fans out rather than load balancing — every connection receives
// every event — so the consumer runs under a lease and the replicas that do
// not hold it stand by.
//
// The "provisioning" in the lease, offset bucket and environment variable names
// is technical debt: they predate the replica and are kept so the stored
// stream position survives.
func startEventsConsumer(ctx context.Context, replica *userReplica) {
	provisioningEnabled := os.Getenv(constants.ProvisioningConsumerEnabledEnvKey) == "true"
	if replica == nil && !provisioningEnabled {
		slog.InfoContext(ctx, "Auth0 events consumer is disabled")
		return
	}

	// CDP provisioning is optional. When it is enabled but cannot be built,
	// the consumer still feeds the replica.
	var orchestrator provisioning.Orchestrator
	if provisioningEnabled {
		orchestrator = newProvisioningOrchestrator(ctx)
	}
	if orchestrator == nil && replica == nil {
		return
	}

	auth0Config, err := newProvisioningAuth0Config(ctx)
	if err != nil {
		logEventsConsumerFailure(ctx, replica != nil, "failed to configure Auth0 for the events consumer", err)
		return
	}
	// The announcer and the user record reader keep the tenant domain: the
	// events override below applies only to the events client, since the stream
	// host may not serve the Management API.
	managementConfig := auth0Config
	// Production reaches Auth0 through a custom domain. The override exists
	// because it is unconfirmed whether every custom domain serves
	// /api/v2/events.
	if host := os.Getenv(constants.Auth0EventsHostEnvKey); host != "" {
		auth0Config.Domain = host
	}

	eventsClient, err := auth0.NewEventsClient(auth0.EventsConfig{}, auth0Config)
	if err != nil {
		logEventsConsumerFailure(ctx, replica != nil, "failed to create the Auth0 events client", err)
		return
	}

	namespace := k8s.PodNamespace()
	if namespace == "" {
		logEventsConsumerFailure(ctx, replica != nil, "failed to start the Auth0 events consumer",
			errors.New("cannot determine the pod namespace"))
		return
	}

	// The announcer is optional: if it cannot be built the consumer still
	// provisions, and only the user_email_verified event is lost. It belongs
	// to the CDP flow, so a replica-only consumer has none.
	var announcer provisioning.Announcer
	if orchestrator != nil {
		announcer = newEmailVerifiedAnnouncer(ctx, managementConfig)
	}

	// The replica needs the full user when an event may omit fields.
	// Retries stay off and the call is bounded for the same reason as
	// provisioning's: one event is handled at a time while holding the lease.
	var users *auth0.UserRecordReader
	if replica != nil {
		users, err = auth0.NewUserRecordReader(httpclient.Config{
			Timeout:    provisioningAuth0Timeout,
			MaxRetries: 0,
		}, managementConfig)
		if err != nil {
			logEventsConsumerFailure(ctx, true, "failed to create the Auth0 user record reader", err)
			return
		}
	}

	lease := k8s.LeaseConfig{
		Name:      constants.LeaseNameProvisioningConsumer,
		Namespace: namespace,
		Identity:  k8s.PodIdentity(),
	}

	go func() {
		// Opened here rather than during the NATS bootstrap: the bucket is
		// created by a JetStream CR from this same release, so on a first
		// install it can lag the pod. Failing that lookup at bootstrap would
		// take down every unrelated subscription with it.
		offsets, err := openProvisioningOffsetStore(ctx)
		if err != nil {
			logEventsConsumerFailure(ctx, replica != nil, "gave up opening the Auth0 events offset bucket", err)
			return
		}

		consumerOptions := []provisioning.ConsumerOption{
			provisioning.WithEventsClient(eventsClient),
			provisioning.WithOffsetStore(offsets),
			provisioning.WithReplayWindow(provisioningReplayWindow(ctx)),
		}
		if orchestrator != nil {
			consumerOptions = append(consumerOptions,
				provisioning.WithProvisioner(orchestrator),
				provisioning.WithAnnouncer(announcer),
			)
		}
		if replica != nil {
			consumerOptions = append(consumerOptions,
				provisioning.WithReplica(replica.applier),
				provisioning.WithUserRecordReader(users),
			)
		}

		consumer, err := provisioning.NewConsumer(consumerOptions...)
		if err != nil {
			logEventsConsumerFailure(ctx, replica != nil, "failed to create the Auth0 events consumer", err)
			return
		}

		if err := k8s.RunAsLeader(ctx, lease, consumer.Run); err != nil {
			logEventsConsumerFailure(ctx, replica != nil, "the Auth0 events consumer stopped", err)
		}
	}()
}

// provisioningCursorBucket is the offset bucket name the chart rendered. The name is
// technical debt: the cursor serves the user replica as well as CDP.
func provisioningCursorBucket() string {
	if name := strings.TrimSpace(os.Getenv(constants.ProvisioningCursorBucketEnvKey)); name != "" {
		return name
	}
	return constants.KVBucketNameProvisioningCursor
}

// openProvisioningOffsetStore opens the offset bucket, retrying until it exists
// or ctx ends. Only the consumer waits; the rest of the service is unaffected.
func openProvisioningOffsetStore(ctx context.Context) (provisioning.OffsetStore, error) {
	bucket := provisioningCursorBucket()

	for attempt := 1; ; attempt++ {
		err := getNATSClient().KeyValueStore(ctx, bucket)
		if err == nil {
			if kv, found := getNATSClient().GetKVStore(bucket); found {
				return provisioning.NewKVOffsetStore(kv)
			}
			err = fmt.Errorf("bucket %q opened but was not registered", bucket)
		}

		// A name NATS rejects is a typo in the chart, not a bucket that has not
		// reconciled yet. Retrying it forever would leave the consumer dead
		// behind a warning indistinguishable from the benign first-install case.
		if errors.Is(err, jetstream.ErrInvalidBucketName) {
			return nil, err
		}

		slog.WarnContext(ctx, "the provisioning offset bucket is not available yet, retrying",
			"bucket", bucket,
			"attempt", attempt,
			"error", err,
		)

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(provisioningBucketRetryWait):
		}
	}
}

// provisioningReplayWindow reads the configured replay window.
func provisioningReplayWindow(ctx context.Context) time.Duration {
	raw := os.Getenv(constants.ProvisioningReplayWindowEnvKey)
	if raw == "" {
		return constants.DefaultProvisioningReplayWindow
	}

	window, err := time.ParseDuration(raw)
	if err != nil || window <= 0 {
		slog.WarnContext(ctx, "invalid provisioning replay window, using the default",
			"value", raw,
			"default", constants.DefaultProvisioningReplayWindow,
		)
		return constants.DefaultProvisioningReplayWindow
	}
	return window
}

// errUserAccountLookupUnavailable is what the account read fails with when the
// account lookup could not be built.
var errUserAccountLookupUnavailable = errors.New("the user account lookup could not be built")

// unavailableUserAccountReader stands in for the account reader that could not
// be built, so that the account read replies unavailable instead of falling
// back to the shared reader, whose retries it must not use.
type unavailableUserAccountReader struct{}

func (unavailableUserAccountReader) GetUser(context.Context, *model.User) (*model.User, error) {
	return nil, errUserAccountLookupUnavailable
}

func (unavailableUserAccountReader) SearchUser(context.Context, *model.User, string) (*model.User, error) {
	return nil, errUserAccountLookupUnavailable
}

// userAccountLookupOptions wires the account lookup of the Auth0 backend. The
// lookup is no condition of start-up: when it could not be built, its two
// subjects reply unavailable and every other subject is served.
func userAccountLookupOptions(ctx context.Context, reader port.UserAccountReader, searcher port.UserAccountSearcher, err error) []service.MessageHandlerOrchestratorOption {
	if err != nil {
		slog.WarnContext(ctx, "user account lookup unavailable", "error", err)
		return []service.MessageHandlerOrchestratorOption{
			service.WithUserAccountReaderForMessageHandler(unavailableUserAccountReader{}),
		}
	}
	return []service.MessageHandlerOrchestratorOption{
		service.WithUserAccountReaderForMessageHandler(reader),
		service.WithUserAccountSearcherForMessageHandler(searcher),
	}
}

// subjectSubscriptions returns every request/reply subject the service
// subscribes to, with the function that receives its messages. It is a
// function of its own so that a test can hold it against the subjects
// HandleMessage routes: a subject missing from either one is never answered.
func subjectSubscriptions(messageHandlerService *MessageHandlerService) map[string]func(context.Context, port.TransportMessenger) {
	return map[string]func(context.Context, port.TransportMessenger){
		constants.UserMetadataUpdateSubject:           messageHandlerService.HandleMessage,
		constants.UserEmailToUserSubject:              messageHandlerService.HandleMessage,
		constants.UserEmailToSubSubject:               messageHandlerService.HandleMessage,
		constants.UserUsernameToSubSubject:            messageHandlerService.HandleMessage,
		constants.UserMetadataReadSubject:             messageHandlerService.HandleMessage,
		constants.UserEmailReadSubject:                messageHandlerService.HandleMessage,
		constants.UserEmailSetPrimarySubject:          messageHandlerService.HandleMessage,
		constants.EmailLinkingSendVerificationSubject: messageHandlerService.HandleMessage,
		constants.EmailLinkingVerifySubject:           messageHandlerService.HandleMessage,
		constants.UserIdentityLinkSubject:             messageHandlerService.HandleMessage,
		constants.UserIdentityUnlinkSubject:           messageHandlerService.HandleMessage,
		constants.UserIdentityListSubject:             messageHandlerService.HandleMessage,
		constants.UserAddAliasSubject:                 messageHandlerService.HandleMessage,
		constants.PasswordUpdateSubject:               messageHandlerService.HandleMessage,
		constants.PasswordResetLinkSubject:            messageHandlerService.HandleMessage,
		constants.ImpersonationTokenExchangeSubject:   messageHandlerService.HandleMessage,
		constants.UserSearchSubject:                   messageHandlerService.HandleMessage,
		constants.UserAccountReadSubject:              messageHandlerService.HandleMessage,
		constants.UserAccountSearchSubject:            messageHandlerService.HandleMessage,
		constants.UserMergeNotifySubject:              messageHandlerService.HandleMessage,
	}
}

// QueueSubscriptions starts all NATS subscriptions with the provided dependencies
func QueueSubscriptions(ctx context.Context) error {
	slog.DebugContext(ctx, "starting NATS subscriptions")

	// Initialize NATS client first
	natsInit(ctx)

	userReaderWriter := newUserReaderWriter(ctx)

	// Authelia has no event stream, so the replica is mirrored from the
	// service's own requests instead of fed by the Auth0 events consumer.
	mirrorAuthelia := os.Getenv(constants.UserRepositoryTypeEnvKey) == constants.UserRepositoryTypeAuthelia

	var replicaOpts []userreplica.ApplierOption
	if mirrorAuthelia {
		replicaOpts = append(replicaOpts, userreplica.WithAnyBaseAccount())
	}
	replica, err := newUserReplica(ctx, replicaOpts...)
	if err != nil {
		return fmt.Errorf("user replica: %w", err)
	}
	activeReplica.Store(replica)
	if replica != nil && mirrorAuthelia {
		userReaderWriter = userreplica.NewMirror(userReaderWriter, replica.applier)
	}

	opts := []service.MessageHandlerOrchestratorOption{
		service.WithUserWriterForMessageHandler(userReaderWriter),
		service.WithUserReaderForMessageHandler(userReaderWriter),
		service.WithEmailHandlerForMessageHandler(userReaderWriter),
		service.WithIdentityLinkerForMessageHandler(userReaderWriter),
		service.WithIdentityUnlinkerForMessageHandler(userReaderWriter),
		service.WithPasswordHandlerForMessageHandler(userReaderWriter),
		service.WithEventPublisherForMessageHandler(getNATSClient()),
	}

	if replica != nil {
		opts = append(opts,
			service.WithUserMergeNotifierForMessageHandler(replica.applier),
			service.WithUsernameResolverForMessageHandler(replica.applier),
		)
	}

	// Only wire the alias manager for backends that meaningfully support
	// system-managed aliases. Authelia returns a backend-specific validation
	// error; leaving it nil lets AddAlias surface the stable
	// "alias_service_unavailable" guard instead.
	userRepoType := os.Getenv(constants.UserRepositoryTypeEnvKey)
	if userRepoType == constants.UserRepositoryTypeAuth0 || userRepoType == constants.UserRepositoryTypeMock || userRepoType == "" {
		opts = append(opts, service.WithAliasManagerForMessageHandler(userReaderWriter))
	}

	if userRepoType == constants.UserRepositoryTypeAuth0 {
		auth0Domain := os.Getenv(constants.Auth0DomainEnvKey)
		if auth0Domain == "" {
			auth0Domain = fmt.Sprintf("%s.auth0.com", os.Getenv(constants.Auth0TenantEnvKey))
		}

		// Built apart from the impersonation flow: the account lookup
		// authorizes no caller, so it does not need it.
		userAccountReader, userAccountSearcher, errAccountLookup := auth0.NewUserAccountLookup(ctx, auth0Domain)
		opts = append(opts, userAccountLookupOptions(ctx, userAccountReader, userAccountSearcher, errAccountLookup)...)

		impersonationFlow, err := auth0.NewImpersonationFlow(ctx, auth0Domain)
		if err != nil {
			slog.WarnContext(ctx, "impersonation flow unavailable", "error", err)
		} else {
			opts = append(opts, service.WithImpersonatorForMessageHandler(impersonationFlow))

			userSearcher, errSearcher := auth0.NewUserSearcher(ctx, auth0Domain, impersonationFlow)
			if errSearcher != nil {
				slog.WarnContext(ctx, "user search unavailable", "error", errSearcher)
			} else {
				opts = append(opts, service.WithUserSearcherForMessageHandler(userSearcher))
			}
		}
	}

	messageHandlerService := NewMessageHandlerService(
		service.NewMessageHandlerOrchestrator(opts...),
	)

	// Get the NATS client - we need to access it directly
	natsClient := getNATSClient()
	if natsClient == nil {
		return fmt.Errorf("NATS client not initialized")
	}

	// Start subscriptions for each subject
	subjects := subjectSubscriptions(messageHandlerService)

	for subject, handler := range subjects {
		slog.DebugContext(ctx, "subscribing to NATS subject", "subject", subject)
		if _, err := natsClient.SubscribeWithTransportMessenger(ctx, subject, constants.AuthServiceQueue, handler); err != nil {
			slog.ErrorContext(ctx, "failed to subscribe to NATS subject",
				"error", err,
				"subject", subject,
			)
			return fmt.Errorf("failed to subscribe to subject %s: %w", subject, err)
		}
	}

	if replica != nil {
		replica.startRelay(ctx)
	}
	startEventsConsumer(ctx, eventsReplica(userRepoType, replica))

	slog.DebugContext(ctx, "NATS subscriptions started successfully")
	return nil
}

// getNATSClient returns the initialized NATS client
// This is a helper function to access the client for subscription management
func getNATSClient() *nats.NATSClient {
	return natsClient.Load()
}

// natsReady reports whether the service is connected to NATS.
func natsReady(ctx context.Context) error {
	client := getNATSClient()
	if client == nil {
		return errors.New("the NATS client has not started")
	}
	return client.IsReady(ctx)
}
