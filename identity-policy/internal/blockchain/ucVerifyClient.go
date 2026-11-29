package blockchain

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"time"

	"privacy-protection/adaptive/pkg/uc"

	"github.com/hyperledger/fabric-gateway/pkg/client"
	"github.com/hyperledger/fabric-gateway/pkg/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// UCVerifyClientConfig configures the Gateway connection to adaptive/chaincode/uc-verify.
type UCVerifyClientConfig struct {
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

// DefaultUCVerifyClientConfig targets Fabric test-network Org1 User1.
func DefaultUCVerifyClientConfig() UCVerifyClientConfig {
	org := "../../../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com"
	return UCVerifyClientConfig{
		MSPID:         "Org1MSP",
		CryptoPath:    org,
		CertPath:      path.Join(org, "users/User1@org1.example.com/msp/signcerts"),
		KeyPath:       path.Join(org, "users/User1@org1.example.com/msp/keystore"),
		TLSCertPath:   path.Join(org, "peers/peer0.org1.example.com/tls/ca.crt"),
		PeerEndpoint:  "dns:///localhost:7051",
		GatewayPeer:   "peer0.org1.example.com",
		ChannelName:   "mychannel",
		ChaincodeName: "ucVerify",
	}
}

// UCVerifyClient submits closed-loop steps 7 and 11 to adaptive/chaincode/uc-verify.
// It implements uc.LedgerAttestor.
type UCVerifyClient struct {
	mspID         string
	certPath      string
	keyPath       string
	tlsCertPath   string
	peerEndpoint  string
	gatewayPeer   string
	channelName   string
	chaincodeName string

	contract *client.Contract
	gateway  *client.Gateway
}

// NewUCVerifyClient connects with DefaultUCVerifyClientConfig.
func NewUCVerifyClient() (*UCVerifyClient, error) {
	return NewUCVerifyClientWithConfig(DefaultUCVerifyClientConfig())
}

// NewUCVerifyClientWithConfig connects using the provided config.
func NewUCVerifyClientWithConfig(cfg UCVerifyClientConfig) (*UCVerifyClient, error) {
	c := &UCVerifyClient{
		mspID:         cfg.MSPID,
		certPath:      cfg.CertPath,
		keyPath:       cfg.KeyPath,
		tlsCertPath:   cfg.TLSCertPath,
		peerEndpoint:  cfg.PeerEndpoint,
		gatewayPeer:   cfg.GatewayPeer,
		channelName:   cfg.ChannelName,
		chaincodeName: cfg.ChaincodeName,
	}
	if err := c.initialize(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *UCVerifyClient) initialize() error {
	conn, err := c.newGrpcConnection()
	if err != nil {
		return fmt.Errorf("gRPC connection: %w", err)
	}
	id, err := c.newIdentity()
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	sign, err := c.newSign()
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	c.gateway, err = client.Connect(
		id,
		client.WithSign(sign),
		client.WithClientConnection(conn),
		client.WithEvaluateTimeout(5*time.Second),
		client.WithEndorseTimeout(15*time.Second),
		client.WithSubmitTimeout(5*time.Second),
		client.WithCommitStatusTimeout(1*time.Minute),
	)
	if err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	network := c.gateway.GetNetwork(c.channelName)
	c.contract = network.GetContract(c.chaincodeName)
	return nil
}

func (c *UCVerifyClient) newGrpcConnection() (*grpc.ClientConn, error) {
	tlsCert, err := os.ReadFile(c.tlsCertPath)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(tlsCert)
	creds := credentials.NewClientTLSFromCert(pool, c.gatewayPeer)
	return grpc.Dial(c.peerEndpoint, grpc.WithTransportCredentials(creds))
}

func (c *UCVerifyClient) newIdentity() (*identity.X509Identity, error) {
	certPath := path.Join(c.certPath, "cert.pem")
	certificatePEM, err := os.ReadFile(certPath)
	if err != nil {
		// Fallback: first file in directory (some test-network layouts).
		entries, dirErr := os.ReadDir(c.certPath)
		if dirErr != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			certificatePEM, err = os.ReadFile(path.Join(c.certPath, e.Name()))
			if err != nil {
				return nil, err
			}
			break
		}
	}
	certificate, err := identity.CertificateFromPEM(certificatePEM)
	if err != nil {
		return nil, err
	}
	return identity.NewX509Identity(c.mspID, certificate)
}

func (c *UCVerifyClient) newSign() (identity.Sign, error) {
	files, err := os.ReadDir(c.keyPath)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no private key in %s", c.keyPath)
	}
	privateKeyPEM, err := os.ReadFile(path.Join(c.keyPath, files[0].Name()))
	if err != nil {
		return nil, err
	}
	privateKey, err := identity.PrivateKeyFromPEM(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	return identity.NewPrivateKeySign(privateKey)
}

// Close releases the Gateway connection.
func (c *UCVerifyClient) Close() {
	if c.gateway != nil {
		c.gateway.Close()
	}
}

// RecordDiscriminator implements uc.LedgerAttestor — closed-loop step 7 (UD).
func (c *UCVerifyClient) RecordDiscriminator(rec uc.UCDiscriminatorRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = c.contract.SubmitTransaction("RecordUCDiscriminator", string(raw))
	if err != nil {
		return fmt.Errorf("RecordUCDiscriminator: %w", err)
	}
	return nil
}

// RecordVerificationStatus implements uc.LedgerAttestor — closed-loop step 11 (DC).
func (c *UCVerifyClient) RecordVerificationStatus(status uc.UCVerificationStatusRecord) error {
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	_, err = c.contract.SubmitTransaction("RecordUCVerificationStatus", string(raw))
	if err != nil {
		return fmt.Errorf("RecordUCVerificationStatus: %w", err)
	}
	return nil
}

// GetUCDiscriminator queries one discriminator record by RecordID.
func (c *UCVerifyClient) GetUCDiscriminator(recordID string) (*uc.UCDiscriminatorRecord, error) {
	raw, err := c.contract.EvaluateTransaction("GetUCDiscriminator", recordID)
	if err != nil {
		return nil, err
	}
	var rec uc.UCDiscriminatorRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// GetUCVerificationStatus queries policy-pair verification status.
func (c *UCVerifyClient) GetUCVerificationStatus(iapp, dapp string) (*uc.UCVerificationStatusRecord, error) {
	raw, err := c.contract.EvaluateTransaction("GetUCVerificationStatus", iapp, dapp)
	if err != nil {
		return nil, err
	}
	var st uc.UCVerificationStatusRecord
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

var _ uc.LedgerAttestor = (*UCVerifyClient)(nil)
