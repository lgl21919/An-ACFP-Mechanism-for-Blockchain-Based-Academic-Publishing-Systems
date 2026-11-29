package config

import (
    "os"
    "path/filepath"
    "strings"
    
    "github.com/hyperledger/fabric-sdk-go/pkg/core/config"
    "github.com/hyperledger/fabric-sdk-go/pkg/fabsdk"
)

// SDKConfig defines the SDK configuration structure
type SDKConfig struct {
    ConfigPath string
    OrgName    string
    UserName   string
}

// InitializeSDK initializes the Fabric SDK (using default configuration)
func InitializeSDK(configPath string) (*fabsdk.FabricSDK, error) {
    sdk, err := fabsdk.New(config.FromFile(configPath))
    if err != nil {
        return nil, err
    }
    return sdk, nil
}

// InitializeSDKForOrg initializes the Fabric SDK for a specific organization, using that organization's credentialStore path
func InitializeSDKForOrg(configPath string, orgName string, usersPath string) (*fabsdk.FabricSDK, error) {
    // Read configuration file
    configBytes, err := os.ReadFile(configPath)
    if err != nil {
        return nil, err
    }
    
    configContent := string(configBytes)
    
    // Get absolute path
    absUsersPath, err := filepath.Abs(usersPath)
    if err != nil {
        absUsersPath = usersPath
    }
    // Normalize path separators
    absUsersPath = filepath.ToSlash(absUsersPath)
    
    // Replace credentialStore path
    // Find and replace the path under credentialStore
    lines := strings.Split(configContent, "\n")
    inCredentialStore := false
    inCryptoStore := false
    for i, line := range lines {
        trimmed := strings.TrimSpace(line)
        if strings.HasPrefix(trimmed, "credentialStore:") {
            inCredentialStore = true
            inCryptoStore = false
        } else if strings.HasPrefix(trimmed, "cryptoStore:") {
            inCryptoStore = true
        } else if inCredentialStore && strings.HasPrefix(trimmed, "path:") {
            // Replace credentialStore path
            lines[i] = "    path: " + absUsersPath
            inCredentialStore = false
        } else if inCryptoStore && strings.HasPrefix(trimmed, "path:") {
            // Replace cryptoStore path
            lines[i] = "      path: " + absUsersPath
            inCryptoStore = false
        } else if trimmed == "" || (!strings.HasPrefix(trimmed, " ") && !strings.HasPrefix(trimmed, "\t")) {
            // Encountered a new top-level key; reset state
            inCredentialStore = false
            inCryptoStore = false
        }
    }
    
    modifiedConfig := strings.Join(lines, "\n")
    
    // Write the modified configuration to a temporary file
    tempConfigPath := filepath.Join(os.TempDir(), "fabric-config-"+orgName+".yaml")
    if err := os.WriteFile(tempConfigPath, []byte(modifiedConfig), 0644); err != nil {
        return nil, err
    }
    
    // Initialize SDK with the temporary configuration file
    sdk, err := fabsdk.New(config.FromFile(tempConfigPath))
    if err != nil {
        return nil, err
    }
    
    return sdk, nil
}
