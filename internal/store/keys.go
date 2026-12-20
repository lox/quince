package store

const (
	KeyCustomerDeleted = "customer-deleted"
	// KeyAccountIdentity holds the Amp user ID a database belongs to.
	KeyAccountIdentity = "account-identity"
	// KeyAccountRegistry, in the primary database only, lists linked accounts.
	KeyAccountRegistry = "accounts"
	// KeyAccountProvisioning, in the primary database only, holds the Amp user
	// whose account is being created.
	KeyAccountProvisioning = "account-provisioning"
	// KeyReviewsConfig and KeyReviewsPending hold the Reviews integration.
	KeyReviewsConfig  = "reviews/config/v1"
	KeyReviewsPending = "reviews/pending/v1"
)
