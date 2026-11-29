#!/bin/bash

echo "=== Academic Publishing System Deployment Script ==="

# 1. Compile Go code
echo "1. Compiling Go code..."
go mod init academic-publishing
go mod tidy
go build -o academic-publishing .

# 2. Compile chaincode
echo "2. Compiling Fabric chaincode..."
cd chaincode
go mod init chaincode
go get github.com/hyperledger/fabric-contract-api-go
go build -o academic-publishing-chaincode .
cd ..

# 3. Run tests
echo "3. Running system tests..."
./academic-publishing

echo "=== Deployment complete ==="

go get github.com/mattn/go-sqlite3
