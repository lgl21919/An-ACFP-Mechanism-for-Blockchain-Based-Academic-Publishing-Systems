// Package blockchain documents the off-chain Gateway client for UC verify
// chaincode. The Fabric implementation lives in
// identity-policy/internal/blockchain (UCVerifyClient) so this adaptive module
// stays free of fabric-gateway dependencies.
//
// Wire into the closed loop:
//
//	client, err := idblockchain.NewUCVerifyClient() // identity-policy/.../blockchain
//	mon := uc.NewMonitorController(3)
//	mon.SetLedger(client) // steps 7 + 11 on ObserveProduction miss path
//
// Unit tests use uc.MemoryLedger / uc.NopLedger instead.
package blockchain
