package blockchain

import (
    "github.com/tap-thesis/privacy-protection-identity/pkg/types"
    "bytes"
    "crypto/x509"
    "encoding/json"
    "fmt"
    "os"
    "path"
    "time"
	"log"
	"encoding/pem"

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

// NewClientWithConfig creates an academic publishing blockchain client with the given config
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

// NewClient creates an academic publishing blockchain client with default config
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

    // Identity and sign
    id, err := c.newIdentity()
    if err != nil {
        return fmt.Errorf("failed to create identity: %w", err)
    }
    
    sign, err := c.newSign()
    if err != nil {
        return fmt.Errorf("failed to create sign: %w", err)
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
    fmt.Println("===== Starting GetAllPapers chaincode call =====")
    
    // Try to catch all possible errors
    defer func() {
        if r := recover(); r != nil {
            fmt.Printf("GetAllPapers encountered a severe error: %v\n", r)
        }
    }()
    
    evaluateResult, err := c.contract.EvaluateTransaction("GetAllPapers")
    if err != nil {
        fmt.Printf("failed to invoke chaincode: %v\n", err)
        return nil, err
    }
    
    fmt.Println("Chaincode call succeeded, returned data length:", len(evaluateResult))
    
    // Print raw returned data for debugging
    fmt.Println("===== Raw data returned from blockchain =====")
    fmt.Println(string(evaluateResult))
    fmt.Println("===============================")

    // Try parsing directly as a Paper array
    var papers []*types.Paper
    err = json.Unmarshal(evaluateResult, &papers)
    if err != nil {
        fmt.Printf("Parse failed, error: %v\n", err)
        
        // Try parsing as a generic JSON structure to inspect the format
        var rawData interface{}
        jsonErr := json.Unmarshal(evaluateResult, &rawData)
        if jsonErr == nil {
            rawJSON, _ := json.MarshalIndent(rawData, "", "  ")
            fmt.Println("===== Parsed as generic JSON structure =====")
            fmt.Println(string(rawJSON))
            fmt.Println("=============================")
        }
        
        // Try manually parsing JSON to handle Metadata being null
        var rawPapers []map[string]interface{}
        if jsonErr = json.Unmarshal(evaluateResult, &rawPapers); jsonErr == nil {
            fmt.Println("Attempting to manually handle Metadata being null")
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

    // Ensure each Paper's Metadata is not nil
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

// Helper functions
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
    log.Printf("Starting to create sign, key path: %s", c.keyPath)
    
    privateKeyPEM, err := c.readFirstFile(c.keyPath)
    if err != nil {
        log.Printf("failed to read private key file: %v", err)
        return nil, fmt.Errorf("failed to read private key file: %w", err)
    }
    log.Printf("Successfully read private key file, length: %d bytes", len(privateKeyPEM))

    // Decode PEM format
    block, _ := pem.Decode(privateKeyPEM)
    if block == nil {
        return nil, fmt.Errorf("unable to decode PEM-formatted private key")
    }
    
    // Parse directly with ParseECPrivateKey
    privateKey, err := x509.ParseECPrivateKey(block.Bytes)
    if err != nil {
        log.Printf("failed to parse EC private key: %v", err)
        return nil, fmt.Errorf("failed to parse EC private key: %w", err)
    }
    log.Printf("Successfully parsed EC private key")

    // Create sign using the parsed EC private key
    sign, err := identity.NewPrivateKeySign(privateKey)
    if err != nil {
        log.Printf("failed to create sign: %v", err)
        return nil, fmt.Errorf("failed to create sign: %w", err)
    }
    log.Printf("Successfully created sign")

    return sign, nil
}

// Modify readFirstFile to match the old version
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