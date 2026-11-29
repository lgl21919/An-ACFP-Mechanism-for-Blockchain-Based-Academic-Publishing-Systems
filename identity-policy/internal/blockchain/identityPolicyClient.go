package blockchain

import (
	"github.com/tap-thesis/privacy-protection-identity/internal/db"
	"github.com/tap-thesis/privacy-protection-identity/pkg/types"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"time"

	"github.com/hyperledger/fabric-gateway/pkg/client"
	"github.com/hyperledger/fabric-gateway/pkg/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// IdentityPolicyClient identity policy blockchain client
type IdentityPolicyClient struct {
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

// NewIdentityPolicyClient creates an identity policy blockchain client (using Org1 User identity)
func NewIdentityPolicyClient(chaincodeName string) (*IdentityPolicyClient, error) {
	// Use Org1 User identity
	orgBasePath := "../../../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com"
	
	client := &IdentityPolicyClient{
		mspID:         "Org1MSP",
		cryptoPath:    orgBasePath,
		certPath:      path.Join(orgBasePath, "users/User1@org1.example.com/msp/signcerts"),
		keyPath:       path.Join(orgBasePath, "users/User1@org1.example.com/msp/keystore"),
		tlsCertPath:   path.Join(orgBasePath, "peers/peer0.org1.example.com/tls/ca.crt"),
		peerEndpoint:  "dns:///localhost:7051",
		gatewayPeer:   "peer0.org1.example.com",
		channelName:   "mychannel",
		chaincodeName: chaincodeName,
	}

	err := client.initialize()
	if err != nil {
		return nil, err
	}

	return client, nil
}

// initialize initializes the blockchain client connection
func (c *IdentityPolicyClient) initialize() error {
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

	// Create Gateway
	c.gateway, err = client.Connect(
		id,
		client.WithSign(sign),
		client.WithClientConnection(clientConnection),
		client.WithEvaluateTimeout(5*time.Second),
		client.WithEndorseTimeout(15*time.Second),
		client.WithSubmitTimeout(5*time.Second),
		client.WithCommitStatusTimeout(1*time.Minute),
	)
	if err != nil {
		return fmt.Errorf("failed to create Gateway: %w", err)
	}

	// Get network and contract
	c.network = c.gateway.GetNetwork(c.channelName)
	c.contract = c.network.GetContract(c.chaincodeName)

	return nil
}

// newGrpcConnection creates a gRPC connection
func (c *IdentityPolicyClient) newGrpcConnection() (*grpc.ClientConn, error) {
	tlsCert, err := os.ReadFile(c.tlsCertPath)
	if err != nil {
		return nil, err
	}

	certPool := x509.NewCertPool()
	certPool.AppendCertsFromPEM(tlsCert)

	transportCredentials := credentials.NewClientTLSFromCert(certPool, c.gatewayPeer)
	connection, err := grpc.Dial(c.peerEndpoint, grpc.WithTransportCredentials(transportCredentials))
	if err != nil {
		return nil, fmt.Errorf("failed to create gRPC connection: %w", err)
	}

	return connection, nil
}

// newIdentity creates an identity
func (c *IdentityPolicyClient) newIdentity() (*identity.X509Identity, error) {
	certPath := path.Join(c.certPath, "cert.pem")
	certificatePEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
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

// newSign creates a sign
func (c *IdentityPolicyClient) newSign() (identity.Sign, error) {
	files, err := os.ReadDir(c.keyPath)
	if err != nil {
		return nil, err
	}

	privateKeyPEM, err := os.ReadFile(path.Join(c.keyPath, files[0].Name()))
	if err != nil {
		return nil, err
	}

	privateKey, err := identity.PrivateKeyFromPEM(privateKeyPEM)
	if err != nil {
		return nil, err
	}

	sign, err := identity.NewPrivateKeySign(privateKey)
	if err != nil {
		return nil, err
	}

	return sign, nil
}

// Close closes the connection
func (c *IdentityPolicyClient) Close() {
	if c.gateway != nil {
		c.gateway.Close()
	}
}

// SaveUserIdentity saves user identity information on-chain
func (c *IdentityPolicyClient) SaveUserIdentity(userInfo db.UserIdentityInfo) error {
	// Convert to the format required by chaincode (uppercase JSON field names)
	chaincodeUserInfo := map[string]interface{}{
		"Username":        userInfo.Username,
		"OffChainID":      userInfo.OffChainID,
		"OnChainIdentity": userInfo.OnChainIdentity,
		"PseudonymBase":   userInfo.PseudonymBase,
		"PhasePseudonym":  userInfo.PhasePseudonym,
		"Role":            userInfo.Role,
		"Phase":           userInfo.Phase,
		"ReviewMode":      userInfo.ReviewMode,
		"Attributes":      userInfo.Attributes,
		// CreatedAt and UpdatedAt are set automatically by chaincode
	}

	userInfoJSON, err := json.Marshal(chaincodeUserInfo)
	if err != nil {
		return fmt.Errorf("failed to serialize user identity information: %w", err)
	}

	// Invoke chaincode
	_, err = c.contract.SubmitTransaction("SaveUserIdentity", string(userInfoJSON))
	if err != nil {
		// Provide more detailed error information
		return fmt.Errorf("failed to invoke SaveUserIdentity chaincode (OffChainID: %s, Phase: %s, Role: %s): %w", 
			userInfo.OffChainID, userInfo.Phase, userInfo.Role, err)
	}

	return nil
}

// GetUserIdentity gets user identity information
func (c *IdentityPolicyClient) GetUserIdentity(offChainID, phase, reviewMode string) (*db.UserIdentityInfo, error) {
	// Invoke chaincode
	result, err := c.contract.EvaluateTransaction("GetUserIdentity", offChainID, phase, reviewMode)
	if err != nil {
		return nil, fmt.Errorf("failed to invoke GetUserIdentity chaincode: %w", err)
	}

	var userInfo db.UserIdentityInfo
	err = json.Unmarshal(result, &userInfo)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize user identity information: %w", err)
	}

	return &userInfo, nil
}

// SaveIdentityPolicy saves an identity protection policy on-chain
func (c *IdentityPolicyClient) SaveIdentityPolicy(
	offChainID string,
	phase types.PublishingPhase,
	role types.UserRole,
	reviewMode types.ReviewMode,
	requiredVisibility types.IdentityVisibility,
	description string,
) error {
	// Build policy object
	policy := map[string]interface{}{
		"OffChainID":        offChainID,
		"Phase":             string(phase),
		"Role":              string(role),
		"ReviewMode":        string(reviewMode),
		"RequiredVisibility": string(requiredVisibility),
		"Description":       description,
	}

	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return fmt.Errorf("failed to serialize identity policy: %w", err)
	}

	// Invoke chaincode
	_, err = c.contract.SubmitTransaction("SaveIdentityPolicy", string(policyJSON))
	if err != nil {
		return fmt.Errorf("failed to invoke SaveIdentityPolicy chaincode: %w", err)
	}

	return nil
}

// GetIdentityPolicy gets an identity protection policy
func (c *IdentityPolicyClient) GetIdentityPolicy(offChainID, phase, role, reviewMode string) (map[string]interface{}, error) {
	// Invoke chaincode
	result, err := c.contract.EvaluateTransaction("GetIdentityPolicy", offChainID, phase, role, reviewMode)
	if err != nil {
		return nil, fmt.Errorf("failed to invoke GetIdentityPolicy chaincode: %w", err)
	}

	var policy map[string]interface{}
	err = json.Unmarshal(result, &policy)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize identity policy: %w", err)
	}

	return policy, nil
}

// BatchSaveUserIdentities batch-saves user identity information
func (c *IdentityPolicyClient) BatchSaveUserIdentities(userInfos []db.UserIdentityInfo) error {
	for _, userInfo := range userInfos {
		err := c.SaveUserIdentity(userInfo)
		if err != nil {
			return fmt.Errorf("failed to save user identity information (OffChainID: %s, Phase: %s): %w", userInfo.OffChainID, userInfo.Phase, err)
		}
	}
	return nil
}

