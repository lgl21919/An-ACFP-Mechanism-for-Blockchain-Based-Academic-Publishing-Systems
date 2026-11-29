package main

import (
    "academic-publishing/config"
    "academic-publishing/user"
    "fmt"
    "log"
    
    "github.com/hyperledger/fabric-sdk-go/pkg/client/msp"
)

func main() {
    // Config file path
    configPath := "./config/config.yaml"
    orgName := "Org1"
    usersPath := "../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com/users"
    caCertPath := "../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com/ca/ca.org1.example.com-cert.pem"
    caCertFile := "localhost-7054-ca-org1.pem"
    
    // Initialize SDK
    sdk, err := config.InitializeSDK(configPath)
    if err != nil {
        log.Fatalf("Failed to initialize SDK: %v", err)
    }
    defer sdk.Close()
    
    // Create user manager
    FabricCAClient, err := user.NewFabricCAClient(sdk, orgName, usersPath, caCertPath, caCertFile)
    if err != nil {
        log.Fatalf("Failed to create user manager: %v", err)
    }
    
    // Example: register and enroll a user
    username := "testuser11"
    userType := "client"
    
    // Define user attributes
    attributes := []msp.Attribute{
        {
            Name:  "role",
            Value: "user",
            ECert: true,
        },
        {
            Name:  "department",
            Value: "IT",
            ECert: true,
        },
    }
    
    // 1. Register user
    fmt.Println("=== Registering user to test-network ===")
    enrollmentSecret, err := FabricCAClient.RegisterUser(username, userType, attributes)
    if err != nil {
        log.Printf("Failed to register user: %v", err)
        return
    }
    
    // 2. Enroll user
    fmt.Println("=== Enrolling user ===")
    err = FabricCAClient.EnrollUser(username, enrollmentSecret)
    if err != nil {
        log.Printf("Failed to enroll user: %v", err)
        return
    }
    
    // 3. Get user signing identity
    fmt.Println("=== Getting user signing identity ===")
    signingIdentity, err := FabricCAClient.GetSigningIdentity(username)
    if err != nil {
        log.Printf("Failed to get signing identity: %v", err)
        return
    }
    
    fmt.Printf("User %s signing identity obtained successfully from test-network\n", signingIdentity.Identifier().ID)
    
    fmt.Println("Successfully connected to test-network and completed user management operations!")
}
