package main

import (
	"log"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

func main() {
	cc, err := contractapi.NewChaincode(&SmartContract{})
	if err != nil {
		log.Fatalf("failed to create uc-verify chaincode: %v", err)
	}
	if err := cc.Start(); err != nil {
		log.Fatalf("failed to start uc-verify chaincode: %v", err)
	}
}
