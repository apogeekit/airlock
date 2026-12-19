// Package airlock implements AT Protocol OAuth for confidential Go web
// applications. Create a client once, serve its MetadataHandler at the
// configured public URL, and share the client across requests.
//
// The application manages its own cookies and user accounts. Airlock manages
// OAuth transactions, credentials and token rotation in the configured stores.
// MemoryStores is suitable for a single-process example.
package airlock
