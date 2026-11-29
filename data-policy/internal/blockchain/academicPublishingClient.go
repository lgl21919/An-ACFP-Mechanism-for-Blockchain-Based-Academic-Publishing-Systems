package blockchain

import (
    "github.com/tap-thesis/privacy-protection-data/internal/data_policy"
    "github.com/tap-thesis/privacy-protection-data/pkg/types"
    "bytes"
    "crypto/x509"
    "encoding/base64"
    "encoding/json"
    "encoding/pem"
    "fmt"
    "log"
    "os"
    "path"
    "time"

    "github.com/hyperledger/fabric-gateway/pkg/client"
    "github.com/hyperledger/fabric-gateway/pkg/identity"
    "google.golang.org/grpc"
    "google.golang.org/grpc/credentials"
)

// BlockchainClientConfig blockchain client configuration
type BlockchainClientConfig struct {
    MSPID         string
    CryptoPath    string
    CertPath      string
    KeyPath       string
    TLSCertPath   string
    PeerEndpoint  string
    GatewayPeer   string
    ChannelName   string
    ChaincodeName string
}

// AcademicPublishingClient academic publishing blockchain client
type AcademicPublishingClient struct {
    mspID         string
    cryptoPath    string
    certPath      string
    keyPath       string
    tlsCertPath   string
    peerEndpoint  string
    gatewayPeer   string
    channelName   string
    chaincodeName string
    
    contract *client.Contract
    gateway  *client.Gateway
    network  *client.Network
}

// NewClientWithConfig creates an academic publishing blockchain client with config
func NewClientWithConfig(config BlockchainClientConfig) (*AcademicPublishingClient, error) {
    apclient := &AcademicPublishingClient{
        mspID:         config.MSPID,
        cryptoPath:    config.CryptoPath,
        certPath:      config.CertPath,
        keyPath:       config.KeyPath,
        tlsCertPath:   config.TLSCertPath,
        peerEndpoint:  config.PeerEndpoint,
        gatewayPeer:   config.GatewayPeer,
        channelName:   config.ChannelName,
        chaincodeName: config.ChaincodeName,
    }
    
    err := apclient.initialize()
    if err != nil {
        return nil, err
    }
    
    return apclient, nil
}

// NewClient creates an academic publishing blockchain client with defaults
func NewClient() (*AcademicPublishingClient, error) {
    config := BlockchainClientConfig{
        MSPID:         "Org1MSP",
        CryptoPath:    "../../test-network/organizations/peerOrganizations/org1.example.com",
        CertPath:      "../../test-network/organizations/peerOrganizations/org1.example.com/users/User1@org1.example.com/msp/signcerts",
        KeyPath:       "../../test-network/organizations/peerOrganizations/org1.example.com/users/User1@org1.example.com/msp/keystore",
        TLSCertPath:   "../../test-network/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt",
        PeerEndpoint:  "dns:///localhost:7051",
        GatewayPeer:   "peer0.org1.example.com",
        ChannelName:   "mychannel",
        ChaincodeName: "basic",
    }
    
    return NewClientWithConfig(config)
}

// initialize initializes the blockchain client connection
func (c *AcademicPublishingClient) initialize() error {
    // gRPC connection
    clientConnection, err := c.newGrpcConnection()
    if err != nil {
        return fmt.Errorf("failed to create gRPC connection: %w", err)
    }

    // Identity and signing
    id, err := c.newIdentity()
    if err != nil {
        return fmt.Errorf("failed to create identity: %w", err)
    }
    
    sign, err := c.newSign()
    if err != nil {
        return fmt.Errorf("failed to create signer: %w", err)
    }

    // Create Gateway connection
    gw, err := client.Connect(
        id,
        client.WithSign(sign),
        client.WithClientConnection(clientConnection),
        client.WithEvaluateTimeout(5*time.Second),
        client.WithEndorseTimeout(30*time.Second),
        client.WithSubmitTimeout(30*time.Second),
        client.WithCommitStatusTimeout(1*time.Minute),
    )
    if err != nil {
        return fmt.Errorf("failed to connect to Gateway: %w", err)
    }

    c.gateway = gw
    c.network = gw.GetNetwork(c.channelName)
    c.contract = c.network.GetContract(c.chaincodeName)

    return nil
}

// Close closes the client connection
func (c *AcademicPublishingClient) Close() {
    if c.gateway != nil {
        c.gateway.Close()
    }
}

// SubmitPaper submits a paper to the blockchain
func (c *AcademicPublishingClient) SubmitPaper(paper *types.Paper) error {
    metadataJSON, _ := json.Marshal(paper.Metadata)
    
    _, err := c.contract.SubmitTransaction("SubmitPaper",
        paper.PaperID,
        paper.Title,
        paper.Abstract,
        paper.ContentHash,
        paper.AuthorIdentity,
        paper.Status,
        paper.Phase,
        string(metadataJSON),
        fmt.Sprintf("%d", paper.Version), // include Version field
    )
    
    return err
}


// ReadPaper reads a paper from the blockchain
func (c *AcademicPublishingClient) ReadPaper(paperID string) (*types.Paper, error) {
    evaluateResult, err := c.contract.EvaluateTransaction("ReadPaper", paperID)
    if err != nil {
        return nil, err
    }

    var paper types.Paper
    err = json.Unmarshal(evaluateResult, &paper)
    if err != nil {
        return nil, err
    }

    return &paper, nil
}

// UpdatePaperStatus updates paper status
func (c *AcademicPublishingClient) UpdatePaperStatus(paperID, newStatus, editorIdentity string) error {
    _, err := c.contract.SubmitTransaction("UpdatePaperStatus", paperID, newStatus, editorIdentity)
    return err
}

// UpdatePaperPhase updates paper phase
func (c *AcademicPublishingClient) UpdatePaperPhase(paperID, newPhase string) error {
    _, err := c.contract.SubmitTransaction("UpdatePaperPhase", paperID, newPhase)
    return err
}

// GetPapersByAuthor gets papers by author
func (c *AcademicPublishingClient) GetPapersByAuthor(authorIdentity string) ([]*types.Paper, error) {
    evaluateResult, err := c.contract.EvaluateTransaction("GetPapersByAuthor", authorIdentity)
    if err != nil {
        return nil, err
    }

    var papers []*types.Paper
    err = json.Unmarshal(evaluateResult, &papers)
    if err != nil {
        return nil, err
    }

    return papers, nil
}

// SendMessage sends a message to the blockchain
func (c *AcademicPublishingClient) SendMessage(message *types.Message) error {
    _, err := c.contract.SubmitTransaction("SendMessage",
        message.MessageID,
        message.PaperID,
        message.FromIdentity,
        message.ToIdentity,
        message.Content,
        message.MessageType,
        message.Phase,
    )
    
    return err
}

// GetMessagesByPaper gets messages for a paper
func (c *AcademicPublishingClient) GetMessagesByPaper(paperID string) ([]*types.Message, error) {
    evaluateResult, err := c.contract.EvaluateTransaction("GetMessagesByPaper", paperID)
    if err != nil {
        return nil, err
    }

    var messages []*types.Message
    err = json.Unmarshal(evaluateResult, &messages)
    if err != nil {
        return nil, err
    }

    return messages, nil
}

// RecordTransaction records a transaction on the blockchain
func (c *AcademicPublishingClient) RecordTransaction(transaction *types.Transaction) error {
    dataJSON, _ := json.Marshal(transaction.Data)
    
    _, err := c.contract.SubmitTransaction("RecordTransaction",
        transaction.TxID,
        transaction.PaperID,
        transaction.UserIdentity,
        transaction.Action,
        transaction.Phase,
        string(dataJSON),
    )
    
    return err
}

// GetAllPapers gets all papers
func (c *AcademicPublishingClient) GetAllPapers() ([]*types.Paper, error) {
    fmt.Println("===== Calling GetAllPapers chaincode =====")
    
    // Catch all possible panics/errors
    defer func() {
        if r := recover(); r != nil {
            fmt.Printf("GetAllPapers panic: %v\n", r)
        }
    }()
    
    evaluateResult, err := c.contract.EvaluateTransaction("GetAllPapers")
    if err != nil {
        fmt.Printf("chaincode invoke failed: %v\n", err)
        return nil, err
    }
    
    fmt.Println("Chaincode call succeeded, payload length:", len(evaluateResult))
    
    // Print raw return data for debugging
    fmt.Println("===== Raw blockchain payload =====")
    fmt.Println(string(evaluateResult))
    fmt.Println("===============================")

    // Try parsing directly as a Paper array
    var papers []*types.Paper
    err = json.Unmarshal(evaluateResult, &papers)
    if err != nil {
        fmt.Printf("parse failed: %v\n", err)
        
        // Try parsing as generic JSON to inspect format
        var rawData interface{}
        jsonErr := json.Unmarshal(evaluateResult, &rawData)
        if jsonErr == nil {
            rawJSON, _ := json.MarshalIndent(rawData, "", "  ")
            fmt.Println("===== Parsed as generic JSON =====")
            fmt.Println(string(rawJSON))
            fmt.Println("=============================")
        }
        
        // Manually parse JSON when Metadata is null
        var rawPapers []map[string]interface{}
        if jsonErr = json.Unmarshal(evaluateResult, &rawPapers); jsonErr == nil {
            fmt.Println("Handling Metadata=null manually")
            for i, rawPaper := range rawPapers {
                paper := &types.Paper{}
                
                // Manually set each field
                if v, ok := rawPaper["PaperID"].(string); ok {
                    paper.PaperID = v
                }
                if v, ok := rawPaper["Title"].(string); ok {
                    paper.Title = v
                }
                if v, ok := rawPaper["Abstract"].(string); ok {
                    paper.Abstract = v
                }
                if v, ok := rawPaper["Content"].(string); ok {
                    paper.Content = v
                }
                if v, ok := rawPaper["ContentHash"].(string); ok {
                    paper.ContentHash = v
                }
                if v, ok := rawPaper["AuthorID"].(string); ok {
                    paper.AuthorID = v
                }
                if v, ok := rawPaper["AuthorIdentity"].(string); ok {
                    paper.AuthorIdentity = v
                }
                if v, ok := rawPaper["Status"].(string); ok {
                    paper.Status = v
                }
                if v, ok := rawPaper["Phase"].(string); ok {
                    paper.Phase = v
                }
                if v, ok := rawPaper["SubmittedAt"].(string); ok {
                    paper.SubmittedAt = v
                }
                if v, ok := rawPaper["UpdatedAt"].(string); ok {
                    paper.UpdatedAt = v
                }
                
                // Ensure Metadata is not nil
                paper.Metadata = make(map[string]string)
                if metadata, ok := rawPaper["Metadata"].(map[string]interface{}); ok {
                    for k, v := range metadata {
                        if strVal, ok := v.(string); ok {
                            paper.Metadata[k] = strVal
                        }
                    }
                }
                
                papers = append(papers, paper)
                fmt.Printf("Manually parsed paper %d: ID=%s\n", i, paper.PaperID)
            }
            
            if len(papers) > 0 {
                fmt.Println("Manual parse succeeded, paper count:", len(papers))
                return papers, nil
            }
        }
        
        return nil, err
    }

    // Ensure every Paper.Metadata is non-nil
    for i, paper := range papers {
        fmt.Printf("Paper %d: ID=%s, Metadata type=%T\n", i, paper.PaperID, paper.Metadata)
        if paper.Metadata == nil {
            paper.Metadata = make(map[string]string)
            fmt.Printf("Paper %d: initialized empty Metadata\n", i)
        }
    }

    return papers, nil
}

// GetPaperHistory gets paper history
func (c *AcademicPublishingClient) GetPaperHistory(paperID string) ([]map[string]interface{}, error) {
    evaluateResult, err := c.contract.EvaluateTransaction("GetPaperHistory", paperID)
    if err != nil {
        return nil, err
    }

    var history []map[string]interface{}
    err = json.Unmarshal(evaluateResult, &history)
    if err != nil {
        return nil, err
    }

    return history, nil
}

// Helper: safely get a string value from a map
func getString(m map[string]interface{}, key string) string {
    if val, ok := m[key]; ok {
        if str, ok := val.(string); ok {
            return str
        }
    }
    return ""
}

// Helpers
func (c *AcademicPublishingClient) newGrpcConnection() (*grpc.ClientConn, error) {
    certificatePEM, err := os.ReadFile(c.tlsCertPath)
    if err != nil {
        return nil, fmt.Errorf("failed to read TLS certificate file: %w", err)
    }

    certificate, err := identity.CertificateFromPEM(certificatePEM)
    if err != nil {
        return nil, err
    }

    certPool := x509.NewCertPool()
    certPool.AddCert(certificate)
    transportCredentials := credentials.NewClientTLSFromCert(certPool, c.gatewayPeer)

    connection, err := grpc.Dial(c.peerEndpoint, grpc.WithTransportCredentials(transportCredentials))
    if err != nil {
        return nil, fmt.Errorf("failed to create gRPC connection: %w", err)
    }

    return connection, nil
}

func (c *AcademicPublishingClient) newIdentity() (*identity.X509Identity, error) {
    certificatePEM, err := c.readFirstFile(c.certPath)
    if err != nil {
        return nil, fmt.Errorf("failed to read certificate file: %w", err)
    }

    certificate, err := identity.CertificateFromPEM(certificatePEM)
    if err != nil {
        return nil, err
    }

    id, err := identity.NewX509Identity(c.mspID, certificate)
    if err != nil {
        return nil, err
    }

    return id, nil
}

func (c *AcademicPublishingClient) newSign() (identity.Sign, error) {
    log.Printf("creating signer, key path: %s", c.keyPath)
    
    privateKeyPEM, err := c.readFirstFile(c.keyPath)
    if err != nil {
        log.Printf("failed to read private key file: %v", err)
        return nil, fmt.Errorf("failed to read private key file: %w", err)
    }
    log.Printf("read private key file successfully, length: %d bytes", len(privateKeyPEM))

    // Decode PEM block
    block, _ := pem.Decode(privateKeyPEM)
    if block == nil {
        return nil, fmt.Errorf("unable to decode PEM private key")
    }
    
    // Try multiple private-key formats
    var privateKey interface{}
    
    // First try PKCS#8 (common in Fabric)
    privateKey, err = x509.ParsePKCS8PrivateKey(block.Bytes)
    if err != nil {
        log.Printf("PKCS#8 parse failed: %v, trying EC format", err)
        // If PKCS#8 fails, try EC private key format
        privateKey, err = x509.ParseECPrivateKey(block.Bytes)
        if err != nil {
            log.Printf("EC parse also failed: %v, trying PKCS#1", err)
            // If EC also fails, try PKCS#1
            privateKey, err = x509.ParsePKCS1PrivateKey(block.Bytes)
            if err != nil {
                return nil, fmt.Errorf("unable to parse private key (tried PKCS8, EC, PKCS1): %w", err)
            }
            log.Printf("parsed private key with PKCS#1")
        } else {
            log.Printf("parsed private key with EC format")
        }
    } else {
        log.Printf("parsed private key with PKCS#8")
    }

    // Create signer from the parsed private key
    sign, err := identity.NewPrivateKeySign(privateKey)
    if err != nil {
        log.Printf("failed to create signer: %v", err)
        return nil, fmt.Errorf("failed to create signer: %w", err)
    }
    log.Printf("signer created successfully")

    return sign, nil
}

// Adjusted readFirstFile to match the previous version
func (c *AcademicPublishingClient) readFirstFile(dirPath string) ([]byte, error) {
    dir, err := os.Open(dirPath)
    if err != nil {
        return nil, err
    }
    defer dir.Close()

    fileNames, err := dir.Readdirnames(1)
    if err != nil {
        return nil, err
    }

    return os.ReadFile(path.Join(dirPath, fileNames[0]))
}

func formatJSON(data []byte) string {
    var prettyJSON bytes.Buffer
    if err := json.Indent(&prettyJSON, data, "", "  "); err != nil {
        return string(data)
    }
    return prettyJSON.String()
}

// SubmitPaperWithEncryption submits an encrypted paper
func (c *AcademicPublishingClient) SubmitPaperWithEncryption(paper types.Paper, participants []string, phase types.PublishingPhase, dataType string, securityLevel types.DataSecurityLevel) (*types.EncryptedPaper, error) {
	// Create data policy manager
	policyManager := data_policy.NewEnhancedDataPolicyManager()
	
	// Convert paper content to bytes
	content := []byte(paper.Content)
	
	// Encrypt paper content by current phase and security level
	encryptedContent, metadata, err := policyManager.EncryptDataWithLevel(content, phase, dataType, participants, securityLevel)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt paper content: %w", err)
	}
	
	// Get encryption policy and its type
	policy, err := policyManager.GetEncryptionPolicyWithLevel(phase, dataType, securityLevel)
	if err != nil {
		return nil, fmt.Errorf("failed to get encryption policy: %w", err)
	}
	policyType := policy.GetPolicyType()
	
	// Build encrypted paper object
	encryptedPaper := &types.EncryptedPaper{
		PaperID:         paper.PaperID,
		Version:         paper.Version,
		Title:           paper.Title,
		Abstract:        paper.Abstract,
		ContentHash:     paper.ContentHash,
		AuthorID:        paper.AuthorID,
		AuthorIdentity:  paper.AuthorIdentity,
		FromUserID:      paper.AuthorID, // defaults to author ID
		FromIdentity:    paper.AuthorIdentity,
		ToUserIDs:       participants,
		ToIdentities:    participants, // simplified; should map to on-chain identities in production
		L1Content:       encryptedContent,
		L1Encrypted:     true,
		L1EncryptionType: policyType,
		L2Content:       make(map[string][]byte),
		L2Encrypted:     false,
		DataType:        types.DataType(dataType),
		SecurityLevel:   securityLevel,
		Status:          paper.Status,
		Phase:           paper.Phase,
		SubmittedAt:     paper.SubmittedAt,
		UpdatedAt:       paper.UpdatedAt,
		Metadata:        metadata,
		AccessControl:   make(map[string]string),
	}
	
	return encryptedPaper, nil
}

// DecryptPaper decrypts a paper
func (c *AcademicPublishingClient) DecryptPaper(encryptedPaper types.EncryptedPaper, participantID string, phase types.PublishingPhase, dataType string, securityLevel types.DataSecurityLevel) (*types.Paper, error) {
	// Create data policy manager
	policyManager := data_policy.NewEnhancedDataPolicyManager()
	
	// Decrypt paper content (using L1Content)
	decryptedContent, err := policyManager.DecryptDataWithLevel(
		encryptedPaper.L1Content,
		encryptedPaper.Metadata,
		phase,
		dataType,
		participantID,
		securityLevel,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt paper content: %w", err)
	}
	
	// Build decrypted paper object
	paper := &types.Paper{
		PaperID:        encryptedPaper.PaperID,
		Title:          encryptedPaper.Title,
		Abstract:       encryptedPaper.Abstract,
		Content:        string(decryptedContent),
		ContentHash:    encryptedPaper.ContentHash,
		AuthorID:       encryptedPaper.AuthorID,
		AuthorIdentity: encryptedPaper.AuthorIdentity,
		Status:         encryptedPaper.Status,
		Phase:          encryptedPaper.Phase,
		SubmittedAt:    encryptedPaper.SubmittedAt,
		UpdatedAt:      encryptedPaper.UpdatedAt,
		Version:        encryptedPaper.Version,
		Metadata:       make(map[string]string), // initialize an empty Metadata map
	}
	
	return paper, nil
}

// StoreDataProtectionPolicy stores a data protection policy on the blockchain
func (c *AcademicPublishingClient) StoreDataProtectionPolicy(policyID string, phase types.PublishingPhase, 
	dataType string, securityLevel types.DataSecurityLevel, policyType, description, createdBy string) error {
	
	_, err := c.contract.SubmitTransaction("StoreDataProtectionPolicy",
		policyID,
		string(phase),
		dataType,
		policyType,
		description,
		createdBy,
		fmt.Sprintf("%d", securityLevel),
	)
	
	return err
}

// GetDataProtectionPolicy gets a data protection policy from the blockchain
func (c *AcademicPublishingClient) GetDataProtectionPolicy(phase types.PublishingPhase, 
	dataType string, securityLevel types.DataSecurityLevel) (map[string]interface{}, error) {
	
	evaluateResult, err := c.contract.EvaluateTransaction("GetDataProtectionPolicy",
		string(phase),
		dataType,
		fmt.Sprintf("%d", securityLevel),
	)
	if err != nil {
		return nil, err
	}
	
	var policy map[string]interface{}
	err = json.Unmarshal(evaluateResult, &policy)
	if err != nil {
		return nil, err
	}
	
	return policy, nil
}

// StoreEncryptedPaper stores an encrypted paper on the blockchain (Level1 and Level2 context)
func (c *AcademicPublishingClient) StoreEncryptedPaper(encryptedPaper *types.EncryptedPaper) error {
	// Convert EncryptedPaper to chaincode format
	paperChaincode := map[string]interface{}{
		"PaperID":         encryptedPaper.PaperID,
		"Version":         encryptedPaper.Version,
		"Title":           encryptedPaper.Title,
		"Abstract":        encryptedPaper.Abstract,
		"ContentHash":     encryptedPaper.ContentHash,
		"AuthorID":        encryptedPaper.AuthorID,
		"AuthorIdentity":  encryptedPaper.AuthorIdentity,
		"fromUserID":      encryptedPaper.FromUserID,
		"FromIdentity":    encryptedPaper.FromIdentity,
		"toUserIDs":       encryptedPaper.ToUserIDs,
		"ToIdentities":    encryptedPaper.ToIdentities,
		"l1_content":      base64.StdEncoding.EncodeToString(encryptedPaper.L1Content),
		"l1_encrypted":     encryptedPaper.L1Encrypted,
		"l1_encryption_type": encryptedPaper.L1EncryptionType,
		"l2_encrypted":     encryptedPaper.L2Encrypted,
		"l2_encryption_type": encryptedPaper.L2EncryptionType,
		"data_type":       string(encryptedPaper.DataType),
		"security_level":  int(encryptedPaper.SecurityLevel),
		"Status":          encryptedPaper.Status,
		"Phase":           encryptedPaper.Phase,
		"SubmittedAt":     encryptedPaper.SubmittedAt,
		"UpdatedAt":       encryptedPaper.UpdatedAt,
	}
	
	// Convert L2Content (map[string][]byte -> map[string]string)
	if encryptedPaper.L2Content != nil {
		l2ContentMap := make(map[string]string)
		for userID, reEncKey := range encryptedPaper.L2Content {
			l2ContentMap[userID] = base64.StdEncoding.EncodeToString(reEncKey)
		}
		paperChaincode["l2_content"] = l2ContentMap
	}
	
	// Convert Metadata (map[string][]byte -> map[string]string)
	if encryptedPaper.Metadata != nil {
		metadataMap := make(map[string]string)
		for key, value := range encryptedPaper.Metadata {
			metadataMap[key] = base64.StdEncoding.EncodeToString(value)
		}
		paperChaincode["Metadata"] = metadataMap
	} else {
		paperChaincode["Metadata"] = make(map[string]string)
	}
	
	// Add AccessControl (required field, even if empty)
	if encryptedPaper.AccessControl != nil {
		paperChaincode["AccessControl"] = encryptedPaper.AccessControl
	} else {
		paperChaincode["AccessControl"] = make(map[string]string)
	}
	
	paperJSON, err := json.Marshal(paperChaincode)
	if err != nil {
		return fmt.Errorf("failed to serialize encrypted paper: %w", err)
	}
	
	_, err = c.contract.SubmitTransaction("StoreEncryptedPaper", string(paperJSON))
	return err
}

// GetEncryptedPaper gets an encrypted paper from the blockchain
func (c *AcademicPublishingClient) GetEncryptedPaper(paperID string) (*types.EncryptedPaper, error) {
	evaluateResult, err := c.contract.EvaluateTransaction("GetEncryptedPaper", paperID)
	if err != nil {
		return nil, err
	}
	
	var paperChaincode map[string]interface{}
	err = json.Unmarshal(evaluateResult, &paperChaincode)
	if err != nil {
		return nil, err
	}
	
	// Convert back to EncryptedPaper format
	encryptedPaper := &types.EncryptedPaper{
		PaperID:        getString(paperChaincode, "PaperID"),
		Version:        int(paperChaincode["Version"].(float64)),
		Title:          getString(paperChaincode, "Title"),
		Abstract:       getString(paperChaincode, "Abstract"),
		ContentHash:    getString(paperChaincode, "ContentHash"),
		AuthorID:       getString(paperChaincode, "AuthorID"),
		AuthorIdentity: getString(paperChaincode, "AuthorIdentity"),
		FromUserID:     getString(paperChaincode, "fromUserID"),
		FromIdentity:   getString(paperChaincode, "FromIdentity"),
		L1Encrypted:    paperChaincode["l1_encrypted"].(bool),
		L1EncryptionType: getString(paperChaincode, "l1_encryption_type"),
		L2Encrypted:    paperChaincode["l2_encrypted"].(bool),
		L2EncryptionType: getString(paperChaincode, "l2_encryption_type"),
		Status:         getString(paperChaincode, "Status"),
		Phase:          getString(paperChaincode, "Phase"),
		SubmittedAt:    getString(paperChaincode, "SubmittedAt"),
		UpdatedAt:      getString(paperChaincode, "UpdatedAt"),
	}
	
	// Convert ToUserIDs and ToIdentities
	if toUserIDs, ok := paperChaincode["toUserIDs"].([]interface{}); ok {
		for _, id := range toUserIDs {
			encryptedPaper.ToUserIDs = append(encryptedPaper.ToUserIDs, id.(string))
		}
	}
	if toIdentities, ok := paperChaincode["ToIdentities"].([]interface{}); ok {
		for _, id := range toIdentities {
			encryptedPaper.ToIdentities = append(encryptedPaper.ToIdentities, id.(string))
		}
	}
	
	// Decode L1Content
	if l1ContentStr, ok := paperChaincode["l1_content"].(string); ok {
		encryptedPaper.L1Content, err = base64.StdEncoding.DecodeString(l1ContentStr)
		if err != nil {
			return nil, fmt.Errorf("failed to decode L1Content: %w", err)
		}
	}
	
	// Decode L2Content
	if l2ContentMap, ok := paperChaincode["l2_content"].(map[string]interface{}); ok {
		encryptedPaper.L2Content = make(map[string][]byte)
		for userID, reEncKeyStr := range l2ContentMap {
			reEncKey, err := base64.StdEncoding.DecodeString(reEncKeyStr.(string))
			if err != nil {
				continue
			}
			encryptedPaper.L2Content[userID] = reEncKey
		}
	}
	
	// Decode Metadata
	if metadataMap, ok := paperChaincode["Metadata"].(map[string]interface{}); ok {
		encryptedPaper.Metadata = make(map[string][]byte)
		for key, valueStr := range metadataMap {
			value, err := base64.StdEncoding.DecodeString(valueStr.(string))
			if err != nil {
				continue
			}
			encryptedPaper.Metadata[key] = value
		}
	}
	
	// Set DataType and SecurityLevel
	if dataTypeStr, ok := paperChaincode["data_type"].(string); ok {
		encryptedPaper.DataType = types.DataType(dataTypeStr)
	}
	if securityLevel, ok := paperChaincode["security_level"].(float64); ok {
		encryptedPaper.SecurityLevel = types.DataSecurityLevel(int(securityLevel))
	}
	
	// Handle AccessControl
	if accessControlMap, ok := paperChaincode["AccessControl"].(map[string]interface{}); ok {
		encryptedPaper.AccessControl = make(map[string]string)
		for key, value := range accessControlMap {
			if strVal, ok := value.(string); ok {
				encryptedPaper.AccessControl[key] = strVal
			}
		}
	} else {
		// If AccessControl is missing, initialize an empty map
		encryptedPaper.AccessControl = make(map[string]string)
	}
	
	return encryptedPaper, nil
}

// GetReEncryptionKey gets the re-encryption key for a specific user
func (c *AcademicPublishingClient) GetReEncryptionKey(paperID, userID string) ([]byte, error) {
	evaluateResult, err := c.contract.EvaluateTransaction("GetReEncryptionKey", paperID, userID)
	if err != nil {
		return nil, err
	}
	
	reEncKey, err := base64.StdEncoding.DecodeString(string(evaluateResult))
	if err != nil {
		return nil, fmt.Errorf("failed to decode re-encryption key: %w", err)
	}
	
	return reEncKey, nil
}