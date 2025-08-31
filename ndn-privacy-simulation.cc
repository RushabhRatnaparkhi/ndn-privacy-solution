/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/**
 * NDN Cache Privacy Solution - C++ Implementation
 * This simulation demonstrates how to protect user privacy in NDN caches
 * using name transformation (HMAC) and content encryption (AES-GCM).
 */

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/ndnSIM-module.h"
#include "ns3/ndnSIM/apps/ndn-app.hpp"
#include "ns3/ndnSIM/helper/ndn-fib-helper.hpp"
#include "ns3/random-variable-stream.h"

// For cryptographic operations
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/aes.h>

#include <map>
#include <sstream>
#include <iomanip>
#include <vector>
#include <string>
#include <memory>

using namespace ns3;
using namespace std;

NS_LOG_COMPONENT_DEFINE("NDNCachePrivacySolution");

// Helper function for clean, descriptive logging
void log(const string& node, const string& message) {
    cout << "[" << left << setw(10) << node << "] " << message << endl;
}

// --------------------------------------------------------------------------
// 1. CRYPTOGRAPHIC SETUP
// --------------------------------------------------------------------------

class SymmetricKeyManager {
public:
    SymmetricKeyManager() {
        // Generate random 32-byte key for name transformation (HMAC)
        RAND_bytes(name_transform_key, 32);
        // Generate random 16-byte key for content encryption (AES-GCM)
        RAND_bytes(content_encryption_key, 16);
        log("KeyManager", "Generated separate keys for name transformation and content encryption.");
    }

    string transformName(const string& originalName) {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int digest_len;
        
        HMAC(EVP_sha256(), name_transform_key, 32,
             reinterpret_cast<const unsigned char*>(originalName.c_str()), 
             originalName.length(), digest, &digest_len);
        
        stringstream ss;
        ss << hex << setfill('0');
        for (unsigned int i = 0; i < digest_len; ++i) {
            ss << setw(2) << static_cast<unsigned int>(digest[i]);
        }
        return ss.str();
    }

    vector<uint8_t> encryptContent(const string& plaintext) {
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        vector<uint8_t> nonce(12);
        RAND_bytes(nonce.data(), 12);
        
        vector<uint8_t> ciphertext(plaintext.length() + 16); // +16 for auth tag
        int len, ciphertext_len;
        
        EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, content_encryption_key, nonce.data());
        EVP_EncryptUpdate(ctx, ciphertext.data(), &len, 
                         reinterpret_cast<const unsigned char*>(plaintext.c_str()), 
                         plaintext.length());
        ciphertext_len = len;
        
        EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len);
        ciphertext_len += len;
        
        // Get authentication tag
        unsigned char tag[16];
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
        
        EVP_CIPHER_CTX_free(ctx);
        
        // Prepend nonce and append tag
        vector<uint8_t> result;
        result.insert(result.end(), nonce.begin(), nonce.end());
        result.insert(result.end(), ciphertext.begin(), ciphertext.begin() + ciphertext_len);
        result.insert(result.end(), tag, tag + 16);
        
        return result;
    }

    string decryptContent(const vector<uint8_t>& encrypted_data) {
        if (encrypted_data.size() < 28) { // 12 (nonce) + 16 (tag) minimum
            throw runtime_error("Invalid encrypted data size");
        }
        
        vector<uint8_t> nonce(encrypted_data.begin(), encrypted_data.begin() + 12);
        vector<uint8_t> ciphertext(encrypted_data.begin() + 12, encrypted_data.end() - 16);
        vector<uint8_t> tag(encrypted_data.end() - 16, encrypted_data.end());
        
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        vector<uint8_t> plaintext(ciphertext.size());
        int len, plaintext_len;
        
        EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, content_encryption_key, nonce.data());
        EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), ciphertext.size());
        plaintext_len = len;
        
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<unsigned char*>(tag.data()));
        
        int ret = EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len);
        EVP_CIPHER_CTX_free(ctx);
        
        if (ret <= 0) {
            throw runtime_error("Decryption failed");
        }
        plaintext_len += len;
        
        return string(plaintext.begin(), plaintext.begin() + plaintext_len);
    }

private:
    unsigned char name_transform_key[32];
    unsigned char content_encryption_key[16];
};

// Global key manager instance
static SymmetricKeyManager* g_keyManager = nullptr;

namespace ns3 {

// Forward declarations
void setupRoutes();
void printScenario2();

// --------------------------------------------------------------------------
// 2. NDN NODE DEFINITIONS
// --------------------------------------------------------------------------

class SecureConsumer : public ndn::App {
public:
    static TypeId GetTypeId() {
        static TypeId tid = TypeId("SecureConsumer")
            .SetParent<ndn::App>()
            .AddConstructor<SecureConsumer>()
            .AddAttribute("OriginalName", "The original name to request",
                         StringValue("/default"),
                         MakeStringAccessor(&SecureConsumer::m_originalName),
                         MakeStringChecker());
        return tid;
    }

    virtual void StartApplication() override {
        ndn::App::StartApplication();
        
        string nodeId = "Consumer-" + to_string(GetNode()->GetId());
        log(nodeId, "Online.");
        
        // Schedule the request
        Simulator::Schedule(Seconds(0.1), &SecureConsumer::RequestContent, this);
    }

    void RequestContent() {
        string nodeId = "Consumer-" + to_string(GetNode()->GetId());
        log(nodeId, "Starting request for original name: '" + m_originalName + "'");
        
        string transformedName = g_keyManager->transformName(m_originalName);
        log(nodeId, "Transformed name to: '" + transformedName.substr(0, 15) + "...'");
        
        auto interest = make_shared<ndn::Interest>(transformedName);
        Ptr<UniformRandomVariable> rand = CreateObject<UniformRandomVariable>();
        interest->setNonce(rand->GetValue(0, std::numeric_limits<uint32_t>::max()));
        interest->setInterestLifetime(ndn::time::milliseconds(1000));
        
        // Call trace (for logging purposes)
        m_transmittedInterests(interest, this, m_face);
        
        // Send interest to the network
        m_appLink->onReceiveInterest(*interest);
    }

    virtual void OnData(shared_ptr<const ndn::Data> data) override {
        string nodeId = "Consumer-" + to_string(GetNode()->GetId());
        string transformedName = data->getName().toUri();
        log(nodeId, "Received Data packet for '" + transformedName.substr(0, 15) + "...'");
        
        try {
            auto content = data->getContent();
            vector<uint8_t> encryptedContent(content.value_begin(), content.value_end());
            string decryptedContent = g_keyManager->decryptContent(encryptedContent);
            log(nodeId, "Successfully decrypted content: '" + decryptedContent + "'");
        } catch (const exception& e) {
            log(nodeId, "DECRYPTION FAILED. This consumer may not have the right key. Error: " + string(e.what()));
        }
    }

    virtual void OnNack(shared_ptr<const ndn::lp::Nack> nack) override {
        string nodeId = "Consumer-" + to_string(GetNode()->GetId());
        log(nodeId, "Received NACK for: '" + nack->getInterest().getName().toUri().substr(0, 15) + "...'");
        log(nodeId, "Reason: No route to destination");
    }

private:
    string m_originalName;
};

class SecureProducer : public ndn::App {
public:
    static TypeId GetTypeId() {
        static TypeId tid = TypeId("SecureProducer")
            .SetParent<ndn::App>()
            .AddConstructor<SecureProducer>();
        return tid;
    }

    virtual void StartApplication() override {
        ndn::App::StartApplication();
        
        // Initialize content store
        m_contentStore["/movies/classic/casablanca.mkv"] = "Here's looking at you, kid.";
        m_contentStore["/docs/top_secret/plan.pdf"] = "Project Gemini is a go.";
        
        // Create secure name mapping and add FIB routes for ALL transformed names
        for (const auto& pair : m_contentStore) {
            string transformedName = g_keyManager->transformName(pair.first);
            m_secureNameMap[transformedName] = pair.first;
            
            // Add route for this specific transformed name to reach this producer
            ndn::FibHelper::AddRoute(GetNode(), transformedName, m_face, 0);
        }
        
        log("Producer", "Online. Content inventory is ready.");
    }

    virtual void OnInterest(shared_ptr<const ndn::Interest> interest) override {
        ndn::App::OnInterest(interest);
        
        string transformedName = interest->getName().toUri();
        // Remove leading slash if present
        if(transformedName[0] == '/') transformedName = transformedName.substr(1);
        
        log("Producer", "Received Interest for: '" + transformedName.substr(0, 15) + "...'");
        
        auto it = m_secureNameMap.find(transformedName);
        if (it != m_secureNameMap.end()) {
            string originalName = it->second;
            string plaintext = m_contentStore[originalName];
            log("Producer", "Found original content: '" + plaintext + "'");
            
            vector<uint8_t> encryptedContent = g_keyManager->encryptContent(plaintext);
            log("Producer", "Content encrypted. Sending Data packet back to the router.");
            
            auto data = make_shared<ndn::Data>(interest->getName());
            data->setFreshnessPeriod(ndn::time::milliseconds(600000)); // 10 minutes
            data->setContent(make_shared<::ndn::Buffer>(encryptedContent.begin(), encryptedContent.end()));
            
            ndn::StackHelper::getKeyChain().sign(*data);
            
            // Call trace (for logging purposes)
            m_transmittedDatas(data, this, m_face);
            
            // Send data back to the network
            m_appLink->onReceiveData(*data);
        } else {
            log("Producer", "No content found for this transformed name.");
        }
    }

private:
    map<string, string> m_contentStore;
    map<string, string> m_secureNameMap;
};

// Attacker class to inspect router cache  
class Attacker {
public:
    static void InspectRouterCache(Ptr<Node> routerNode) {
        cout << "\n" << string(60, '=') << endl;
        log("Attacker", "Hacking into the router to inspect its cache...");
        
        // Access the NDN stack's Content Store
        auto ndnL3 = routerNode->GetObject<ndn::L3Protocol>();
        if (ndnL3) {
            auto forwarder = ndnL3->getForwarder();
            auto& cs = forwarder->getCs();
            
            if (cs.size() == 0) {
                log("Attacker", "Cache is empty.");
            } else {
                log("Attacker", "SUCCESS! I can see the names of all cached items:");
                int count = 0;
                for (auto it = cs.begin(); it != cs.end(); ++it) {
                    string name = it->getName().toUri();
                    // Only show our content, not NFD management packets
                    if (name.find("/localhost") == string::npos) {
                        cout << "             - " << name.substr(0, 50) << "..." << endl;
                        count++;
                    }
                }
                if (count == 0) {
                    log("Attacker", "Cache only contains management packets - no user content cached yet.");
                } else {
                    log("Attacker", "CONCLUSION: The names are meaningless. I can't tell what users are watching.");
                }
            }
        }
        cout << string(60, '=') << "\n" << endl;
    }
};

void setupRoutes() {
    // Add routes from each consumer node to producer node for any name
    ndn::FibHelper::AddRoute(Names::Find<Node>("Consumer-1"), "/", 
                            Names::Find<Node>("Router"), 1);
    ndn::FibHelper::AddRoute(Names::Find<Node>("Consumer-2"), "/", 
                            Names::Find<Node>("Router"), 1);  
    ndn::FibHelper::AddRoute(Names::Find<Node>("Router"), "/", 
                            Names::Find<Node>("Producer"), 1);
    
    log("Router", "Routes configured - all traffic forwarded to Producer.");
}

void printScenario2() {
    cout << "\n--- SCENARIO 2: A second consumer requests the SAME content (Cache Hit) ---" << endl;
}

NS_OBJECT_ENSURE_REGISTERED(SecureConsumer);
NS_OBJECT_ENSURE_REGISTERED(SecureProducer);

int main(int argc, char* argv[]) {
    // Initialize the key manager
    g_keyManager = new SymmetricKeyManager();
    
    // Read optional command-line parameters
    CommandLine cmd;
    cmd.Parse(argc, argv);

    // Create nodes
    NodeContainer nodes;
    nodes.Create(4); // Consumer1, Consumer2, Router, Producer
    
    Names::Add("Consumer-1", nodes.Get(0));
    Names::Add("Consumer-2", nodes.Get(1)); 
    Names::Add("Router", nodes.Get(2));
    Names::Add("Producer", nodes.Get(3));

    // Setting default parameters for PointToPoint links and channels
    Config::SetDefault("ns3::PointToPointNetDevice::DataRate", StringValue("10Mbps"));
    Config::SetDefault("ns3::PointToPointChannel::Delay", StringValue("10ms"));
    Config::SetDefault("ns3::DropTailQueue<Packet>::MaxSize", StringValue("20p"));

    // Create network topology
    PointToPointHelper p2p;
    p2p.Install(nodes.Get(0), nodes.Get(2)); // Consumer1 <-> Router
    p2p.Install(nodes.Get(1), nodes.Get(2)); // Consumer2 <-> Router  
    p2p.Install(nodes.Get(2), nodes.Get(3)); // Router <-> Producer

    // Install NDN stack on all nodes
    ndn::StackHelper ndnHelper;
    ndnHelper.SetDefaultRoutes(true);
    ndnHelper.InstallAll();

    // Install Producer first (so it can register its prefixes)
    ndn::AppHelper producerHelper("SecureProducer");
    ApplicationContainer producerApps = producerHelper.Install(nodes.Get(3));
    producerApps.Start(Seconds(0.0));

    // Wait a bit for producer to register, then add global routes
    Simulator::Schedule(Seconds(0.5), &setupRoutes);

    // Install Consumer 1
    ndn::AppHelper consumer1Helper("SecureConsumer");
    consumer1Helper.SetAttribute("OriginalName", StringValue("/movies/classic/casablanca.mkv"));
    ApplicationContainer consumer1Apps = consumer1Helper.Install(nodes.Get(0));
    consumer1Apps.Start(Seconds(1.0));
    consumer1Apps.Stop(Seconds(2.0));

    // Install Consumer 2 (requests same content later)
    ndn::AppHelper consumer2Helper("SecureConsumer");
    consumer2Helper.SetAttribute("OriginalName", StringValue("/movies/classic/casablanca.mkv"));
    ApplicationContainer consumer2Apps = consumer2Helper.Install(nodes.Get(1));
    consumer2Apps.Start(Seconds(3.0));
    consumer2Apps.Stop(Seconds(4.0));

    // Schedule attacker inspection after first request
    Simulator::Schedule(Seconds(2.0), &Attacker::InspectRouterCache, nodes.Get(2));

    cout << "\n--- SCENARIO 1: First-time request (Cache Miss) ---" << endl;
    
    // Schedule scenario 2 message
    Simulator::Schedule(Seconds(2.5), &printScenario2);

    Simulator::Stop(Seconds(5.0));
    cout << "Starting simulation..." << endl;
    Simulator::Run();
    Simulator::Destroy();
    
    delete g_keyManager;
    cout << "Simulation finished." << endl;
    return 0;
}

} // namespace ns3

int main(int argc, char* argv[]) {
    return ns3::main(argc, argv);
}
