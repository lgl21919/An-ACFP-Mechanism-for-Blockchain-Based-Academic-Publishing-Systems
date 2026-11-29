'use strict';

const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

/**
 * Academic Publishing Workload Module
 */
class AcademicPublishingWorkload extends WorkloadModuleBase {
    constructor() {
        super();
        this.paperIDs = [];
        this.policyIDs = [];
    }

    /**
     * Initialize workload module
     */
    async initializeWorkloadModule(workerIndex, totalWorkers, roundIndex, roundArguments, sutAdapter, sutContext) {
        await super.initializeWorkloadModule(workerIndex, totalWorkers, roundIndex, roundArguments, sutAdapter, sutContext);

        console.log(`Worker ${this.workerIndex}: initializing workload module`);

        // Init phase: store data protection policies
        const policyCount = this.roundArguments.policyCount || 5;
        for (let i = 0; i < policyCount; i++) {
            const policyID = `policy_REVIEW_MANUSCRIPT_${this.workerIndex}_${i}`;
            this.policyIDs.push(policyID);
            
            const request = {
                contractId: this.roundArguments.contractId,
                contractFunction: 'StoreDataProtectionPolicy',
                invokerIdentity: 'User1',
                contractArguments: [
                    policyID,  // policyID
                    'REVIEW',   // phase
                    'MANUSCRIPT', // dataType
                    'ECDH_HKDF', // policyType
                    `Review-phase paper data Level1 encryption policy_${i}`, // description
                    'User1',    // createdBy
                    '1'         // securityLevel (string, will be converted to int in chaincode)
                ],
                readOnly: false
            };

            try {
                await this.sutAdapter.sendRequests(request);
                console.log(`Worker ${this.workerIndex}: stored policy ${policyID}`);
            } catch (error) {
                console.error(`Worker ${this.workerIndex}: failed to store policy ${policyID}:`, error.message);
            }
        }

        // Init phase: create some encrypted papers
        const paperCount = this.roundArguments.paperCount || 10;
        for (let i = 0; i < paperCount; i++) {
            const paperID = `paper_${this.workerIndex}_${i}_${Date.now()}`;
            this.paperIDs.push(paperID);
            
            // Create encrypted paper JSON (simplified; production should include full EncryptedPaper structure)
            const encryptedPaper = {
                PaperID: paperID,
                Version: 1,
                Title: `Test paper title_${i}`,
                Abstract: `Test paper abstract_${i}`,
                ContentHash: `hash_${paperID}`,
                AuthorID: `author_${this.workerIndex}`,
                AuthorIdentity: 'User1@org1.example.com',
                fromUserID: `editor_${this.workerIndex}`,
                FromIdentity: 'User1@org1.example.com',
                toUserIDs: [`author_${this.workerIndex}`, `reviewer_${this.workerIndex}`],
                ToIdentities: ['User1@org1.example.com', 'User1@org1.example.com'],
                l1_content: Buffer.from(`encrypted_content_${paperID}`).toString('base64'),
                l1_encrypted: true,
                l1_encryption_type: 'ECDH_HKDF',
                l2_content: {
                    [`author_${this.workerIndex}`]: Buffer.from(`reencryption_key_author_${paperID}`).toString('base64'),
                    [`reviewer_${this.workerIndex}`]: Buffer.from(`reencryption_key_reviewer_${paperID}`).toString('base64')
                },
                l2_encrypted: true,
                l2_encryption_type: 'PROXY_REENCRYPTION',
                data_type: 'MANUSCRIPT',
                security_level: 1,
                Status: 'UNDER_REVIEW',
                Phase: 'REVIEW',
                SubmittedAt: new Date().toISOString(),
                UpdatedAt: new Date().toISOString(),
                Metadata: {
                    'createdBy': 'CaliperTest',
                    'testType': 'performance'
                },
                AccessControl: {}
            };

            const request = {
                contractId: this.roundArguments.contractId,
                contractFunction: 'StoreEncryptedPaper',
                invokerIdentity: 'User1',
                contractArguments: [JSON.stringify(encryptedPaper)],
                readOnly: false
            };

            try {
                await this.sutAdapter.sendRequests(request);
                console.log(`Worker ${this.workerIndex}: stored encrypted paper ${paperID}`);
            } catch (error) {
                console.error(`Worker ${this.workerIndex}: failed to store encrypted paper ${paperID}:`, error.message);
            }
        }

        console.log(`Worker ${this.workerIndex}: initialization complete, created ${policyCount} policies and ${paperCount} papers`);
    }

    /**
     * Submit transaction - execute different test scenarios based on configuration
     */
    async submitTransaction() {
        const testType = this.roundArguments.testType || 'mixed';
        let request;

        switch (testType) {
            case 'storePolicy':
                // Test scenario 1: store data protection policy
                request = this.createStorePolicyRequest();
                break;
            
            case 'storePaper':
                // Test scenario 2: store encrypted paper
                request = this.createStorePaperRequest();
                break;
            
            case 'getPaper':
                // Test scenario 3: get encrypted paper
                request = this.createGetPaperRequest();
                break;
            
            case 'getPolicy':
                // Test scenario 4: get data protection policy
                request = this.createGetPolicyRequest();
                break;
            
            case 'getReKey':
                // Test scenario 5: get re-encryption key
                request = this.createGetReKeyRequest();
                break;
            
            case 'mixed':
            default:
                // Mixed test scenario: randomly select operation type
                const operations = ['storePaper', 'getPaper', 'getPolicy', 'getReKey'];
                const randomOp = operations[Math.floor(Math.random() * operations.length)];
                
                switch (randomOp) {
                    case 'storePaper':
                        request = this.createStorePaperRequest();
                        break;
                    case 'getPaper':
                        request = this.createGetPaperRequest();
                        break;
                    case 'getPolicy':
                        request = this.createGetPolicyRequest();
                        break;
                    case 'getReKey':
                        request = this.createGetReKeyRequest();
                        break;
                }
                break;
        }

        if (request) {
            await this.sutAdapter.sendRequests(request);
        }
    }

    /**
     * Create request to store a data protection policy
     */
    createStorePolicyRequest() {
        const policyID = `policy_REVIEW_MANUSCRIPT_${this.workerIndex}_${Date.now()}`;
        return {
            contractId: this.roundArguments.contractId,
            contractFunction: 'StoreDataProtectionPolicy',
            invokerIdentity: 'User1',
            contractArguments: [
                policyID,  // policyID
                'REVIEW',   // phase
                'MANUSCRIPT', // dataType
                'ECDH_HKDF', // policyType
                `Review-phase paper data Level1 encryption policy_${Date.now()}`, // description
                'User1',    // createdBy
                '1'         // securityLevel (string, will be converted to int in chaincode)
            ],
            readOnly: false
        };
    }

    /**
     * Create request to store an encrypted paper
     */
    createStorePaperRequest() {
        const paperID = `paper_${this.workerIndex}_${Date.now()}`;
        const encryptedPaper = {
            PaperID: paperID,
            Version: 1,
            Title: `Test paper title_${Date.now()}`,
            Abstract: `Test paper abstract_${Date.now()}`,
            ContentHash: `hash_${paperID}`,
            AuthorID: `author_${this.workerIndex}`,
            AuthorIdentity: 'User1@org1.example.com',
            fromUserID: `editor_${this.workerIndex}`,
            FromIdentity: 'User1@org1.example.com',
            toUserIDs: [`author_${this.workerIndex}`, `reviewer_${this.workerIndex}`],
            ToIdentities: ['User1@org1.example.com', 'User1@org1.example.com'],
            l1_content: Buffer.from(`encrypted_content_${paperID}`).toString('base64'),
            l1_encrypted: true,
            l1_encryption_type: 'ECDH_HKDF',
            l2_content: {
                [`author_${this.workerIndex}`]: Buffer.from(`reencryption_key_author_${paperID}`).toString('base64'),
                [`reviewer_${this.workerIndex}`]: Buffer.from(`reencryption_key_reviewer_${paperID}`).toString('base64')
            },
            l2_encrypted: true,
            l2_encryption_type: 'PROXY_REENCRYPTION',
            data_type: 'MANUSCRIPT',
            security_level: 1,
            Status: 'UNDER_REVIEW',
            Phase: 'REVIEW',
            SubmittedAt: new Date().toISOString(),
            UpdatedAt: new Date().toISOString(),
            Metadata: {
                'createdBy': 'CaliperTest',
                'testType': 'performance'
            },
            AccessControl: {}
        };

        return {
            contractId: this.roundArguments.contractId,
            contractFunction: 'StoreEncryptedPaper',
            invokerIdentity: 'User1',
            contractArguments: [JSON.stringify(encryptedPaper)],
            readOnly: false
        };
    }

    /**
     * Create request to get an encrypted paper
     */
    createGetPaperRequest() {
        if (this.paperIDs.length === 0) {
            // If no papers created yet, create a new one
            return this.createStorePaperRequest();
        }
        
        const randomIndex = Math.floor(Math.random() * this.paperIDs.length);
        const paperID = this.paperIDs[randomIndex];
        
        return {
            contractId: this.roundArguments.contractId,
            contractFunction: 'GetEncryptedPaper',
            invokerIdentity: 'User1',
            contractArguments: [paperID],
            readOnly: true
        };
    }

    /**
     * Create request to get a data protection policy
     */
    createGetPolicyRequest() {
        return {
            contractId: this.roundArguments.contractId,
            contractFunction: 'GetDataProtectionPolicy',
            invokerIdentity: 'User1',
            contractArguments: [
                'REVIEW',
                'MANUSCRIPT',
                '1'  // securityLevel (string, will be converted to int in chaincode)
            ],
            readOnly: true
        };
    }

    /**
     * Create request to get a re-encryption key
     */
    createGetReKeyRequest() {
        if (this.paperIDs.length === 0) {
            // If no papers created yet, create a new one
            return this.createStorePaperRequest();
        }
        
        const randomIndex = Math.floor(Math.random() * this.paperIDs.length);
        const paperID = this.paperIDs[randomIndex];
        const userID = `author_${this.workerIndex}`;
        
        return {
            contractId: this.roundArguments.contractId,
            contractFunction: 'GetReEncryptionKey',
            invokerIdentity: 'User1',
            contractArguments: [paperID, userID],
            readOnly: true
        };
    }

    /**
     * Clean up workload module
     */
    async cleanupWorkloadModule() {
        console.log(`Worker ${this.workerIndex}: cleaning up workload module`);
    }
}

/**
 * Create workload module instance
 */
function createWorkloadModule() {
    return new AcademicPublishingWorkload();
}

module.exports.createWorkloadModule = createWorkloadModule;
