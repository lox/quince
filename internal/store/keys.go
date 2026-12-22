package store

const (
	KeyCustomerDeleted = "customer-deleted"
	// KeyAccountIdentity binds a partition to its immutable owner.
	KeyAccountIdentity = "account-identity"
	// KeyAccountRegistry holds SharedRegistry or the legacy linked file list.
	KeyAccountRegistry = "accounts"
	// KeyAccountProvisioning, in the primary database only, holds the Amp user
	// whose account is being created.
	KeyAccountProvisioning = "account-provisioning"
	// KeyReviewsConfig and KeyReviewsPending hold the Reviews integration.
	KeyReviewsConfig  = "reviews/config/v1"
	KeyReviewsPending = "reviews/pending/v1"
	KeyReviewSigning  = "reviews/signing/v1"
)
