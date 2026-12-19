// Package storage defines Airlock's persistence contracts and in-memory
// implementations. Applications typically use airlock.MemoryStores for
// development. Custom adapters are trusted with private OAuth credentials.
//
// Session and AuthorizationTransaction are complete server-side records.
// Use the corresponding cipher for durable storage. Ordinary JSON cannot
// restore a working login or session.
package storage
