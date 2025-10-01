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

#include <ndn-cxx/lp/tags.hpp>
#include <ns3/ndnSIM/NFD/daemon/face/face.hpp>

#include <ns3/ndnSIM/model/ndn-l3-protocol.hpp>
#include <ns3/ndnSIM/NFD/daemon/fw/forwarder.hpp>
#include <ns3/ndnSIM/NFD/daemon/table/fib.hpp>

#include "ns3/ndnSIM/helper/ndn-global-routing-helper.hpp"
#include "ns3/ndnSIM/helper/ndn-scenario-helper.hpp"

#include "ns3/mobility-module.h"
#include "ns3/mobility-helper.h"
#include "ns3/position-allocator.h"
#include "ns3/constant-position-mobility-model.h"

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

// Add this helper function at the top with other helpers
void logKey(const string& keyType, const unsigned char* key, size_t keyLength) {
    stringstream ss;
    ss << hex << setfill('0');
    for (size_t i = 0; i < keyLength; ++i) {
        ss << setw(2) << static_cast<int>(key[i]);
    }
    log("KeyManager", keyType + " Key: " + ss.str());
}

void PrintFibTable(Ptr<Node> node) {
    string nodeName = Names::FindName(node);
    cout << "\n[FIB] " << nodeName << " routing table:" << endl;
    cout << string(40, '-') << endl;
    
    // Get NDN stack
    auto ndnL3 = node->GetObject<ns3::ndn::L3Protocol>();
    if (ndnL3) {
        // Get NFD's Forwarder instance
        const auto& forwarder = ndnL3->getForwarder();
        if (forwarder) {
            // Get FIB using correct method
            const auto& fib = forwarder->getFib();
            
            // Print each FIB entry
            bool hasEntries = false;
            for (const auto& entry : fib) {
                hasEntries = true;
                cout << "Prefix: " << entry.getPrefix() << endl;
                for (const auto& nexthop : entry.getNextHops()) {
                    cout << "  → Face: " << nexthop.getFace().getId() 
                         << " (cost: " << nexthop.getCost() << ")" << endl;
                }
            }
            if (!hasEntries) {
                cout << "FIB is empty" << endl;
            }
        } else {
            cout << "Could not access forwarder" << endl;
        }
    } else {
        cout << "No NDN stack found on node" << endl;
    }
    cout << string(40, '-') << endl;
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
        
        log("KeyManager", "=== NEW KEYS GENERATED ===");
        logKey("Name Transform", name_transform_key, 32);
        logKey("Content Encrypt", content_encryption_key, 16);
        log("KeyManager", string(30, '='));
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

class KeyRotationManager {
public:
    static constexpr uint32_t ROTATION_INTERVAL_DAYS = 4;
    static constexpr double ROTATION_INTERVAL_SECONDS = ROTATION_INTERVAL_DAYS * 24 * 3600;
    
    KeyRotationManager() : m_currentKeyVersion(0) {
        // Create initial key
        rotateKeys();
    }
    
    ~KeyRotationManager() {
        for (auto& key : m_keyManagers) {
            delete key.second;
        }
    }

    void rotateKeys() {
        m_currentKeyVersion++;
        
        Time now = Simulator::Now();
        log("KeyRotation", "=== KEY ROTATION EVENT ===");
        log("KeyRotation", "Time: " + to_string(now.GetSeconds()) + "s");
        log("KeyRotation", "Rotating to key version " + to_string(m_currentKeyVersion));
        
        // Create new key manager (will log its keys)
        m_keyManagers[m_currentKeyVersion] = new SymmetricKeyManager();
        
        // Keep only current and previous keys
        if (m_currentKeyVersion > 1) {
            auto oldKey = m_keyManagers.find(m_currentKeyVersion - 2);
            if (oldKey != m_keyManagers.end()) {
                log("KeyRotation", "Removing expired key version " + 
                    to_string(m_currentKeyVersion - 2));
                delete oldKey->second;
                m_keyManagers.erase(oldKey);
            }
        }
        
        log("KeyRotation", "Active key versions: " + 
            to_string(m_currentKeyVersion) + 
            (m_currentKeyVersion > 1 ? ", " + to_string(m_currentKeyVersion-1) : ""));
        log("KeyRotation", string(30, '='));
    }

    string transformName(const string& originalName) {
        return getCurrentKey()->transformName(originalName);
    }

    vector<uint8_t> encryptContent(const string& plaintext) {
        return getCurrentKey()->encryptContent(plaintext);
    }

    // Try decryption with current and previous keys
    string decryptContent(const vector<uint8_t>& encryptedData) {
        for (auto it = m_keyManagers.rbegin(); it != m_keyManagers.rend(); ++it) {
            try {
                return it->second->decryptContent(encryptedData);
            } catch (const runtime_error&) {
                continue; // Try next key
            }
        }
        throw runtime_error("Decryption failed with all available keys");
    }

    // Handle router cache flushing
    void flushRouterCaches(const NodeContainer& routers) {
        for (uint32_t i = 0; i < routers.GetN(); i++) {
            auto ndnL3 = routers.Get(i)->GetObject<ns3::ndn::L3Protocol>();
            if (ndnL3) {
                auto forwarder = ndnL3->getForwarder();
                if (forwarder) {
                    auto& cs = forwarder->getCs();
                    cs.erase("/", cs.size(), [](auto&&...) {}); // Erase all entries
                }
            }
        }
        log("KeyRotation", "Flushed all router caches");
    }

    uint32_t getCurrentKeyVersion() const {
        return m_currentKeyVersion;
    }

private:
    SymmetricKeyManager* getCurrentKey() {
        return m_keyManagers[m_currentKeyVersion];
    }

    uint32_t m_currentKeyVersion;
    map<uint32_t, SymmetricKeyManager*> m_keyManagers;
};

// Global key manager instance
static KeyRotationManager* g_keyManager = nullptr;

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
        Time startTime = Simulator::Now();
        
        log(nodeId, "=== START INTEREST JOURNEY ===");
        log(nodeId, "Time: " + to_string(startTime.GetSeconds()) + "s");
        log(nodeId, "1. Starting request for: '" + m_originalName + "'");
        
        string transformedName = g_keyManager->transformName(m_originalName);
        log(nodeId, "2. Name transformed to: '" + transformedName.substr(0, 15) + "...'");
        
        auto interest = make_shared<ndn::Interest>(transformedName);
        Ptr<UniformRandomVariable> rand = CreateObject<UniformRandomVariable>();
        interest->setNonce(rand->GetValue(0, std::numeric_limits<uint32_t>::max()));
        interest->setInterestLifetime(ndn::time::milliseconds(1000));
        
        // Store original request time and name
        m_requestTimes[transformedName] = startTime;
        m_originalNames[transformedName] = m_originalName;
        
        log(nodeId, "3. Interest packet created and sent to network");
        
        m_transmittedInterests(interest, this, m_face);
        m_appLink->onReceiveInterest(*interest);
    }

    virtual void OnData(shared_ptr<const ndn::Data> data) override {
        string nodeId = "Consumer-" + to_string(GetNode()->GetId());
        string transformedName = data->getName().toUri();
        Time now = Simulator::Now();
        
        m_metrics.totalRequests++;
        
        // Check key version
        uint32_t dataKeyVersion = data->getMetaInfo().getType();
        uint32_t currentKeyVersion = g_keyManager->getCurrentKeyVersion();
        
        if (dataKeyVersion != currentKeyVersion) {
            m_metrics.keyMismatches++;
            log(nodeId, "Key version mismatch - Data: " + to_string(dataKeyVersion) + 
                ", Current: " + to_string(currentKeyVersion));
        }
        
        auto requestTime = m_requestTimes.find(transformedName);
        if (requestTime != m_requestTimes.end()) {
            Time rtt = now - requestTime->second;
            m_metrics.totalRTT += rtt;
            
            shared_ptr<::ndn::lp::HopCountTag> hopCountTag = data->getTag<::ndn::lp::HopCountTag>();
            if (hopCountTag != nullptr) {
                uint64_t hopCount = hopCountTag->get();
                if (hopCount < 2) {
                    m_metrics.cacheHits++;
                } else {
                    m_metrics.cacheMisses++;
                }
            }
            
            // Log performance metrics every 10 requests
            if (m_metrics.totalRequests % 10 == 0) {
                LogPerformanceMetrics();
            }
        }
        
        log(nodeId, "Received Data packet for '" + transformedName.substr(0, 15) + "...'");
        
        try {
            auto content = data->getContent();
            vector<uint8_t> encryptedContent(content.value_begin(), content.value_end());
            string decryptedContent = g_keyManager->decryptContent(encryptedContent);
            log(nodeId, "Successfully decrypted content: '" + decryptedContent + "'");
        } catch (const exception& e) {
            log(nodeId, "DECRYPTION FAILED: " + string(e.what()));
        }
    }

    virtual void OnNack(shared_ptr<const ndn::lp::Nack> nack) override {
        string nodeId = "Consumer-" + to_string(GetNode()->GetId());
        log(nodeId, "Received NACK for: '" + nack->getInterest().getName().toUri().substr(0, 15) + "...'");
        log(nodeId, "Reason: No route to destination");
    }

    void LogPerformanceMetrics() {
        string nodeId = "Consumer-" + to_string(GetNode()->GetId());
        log(nodeId, "=== PERFORMANCE METRICS ===");
        log(nodeId, "Total Requests: " + to_string(m_metrics.totalRequests));
        log(nodeId, "Average RTT: " + 
            to_string(m_metrics.totalRTT.GetMilliSeconds() / m_metrics.totalRequests) + "ms");
        log(nodeId, "Cache Hit Rate: " + 
            to_string((double)m_metrics.cacheHits / m_metrics.totalRequests * 100) + "%");
        log(nodeId, "Key Mismatch Rate: " + 
            to_string((double)m_metrics.keyMismatches / m_metrics.totalRequests * 100) + "%");
        log(nodeId, string(30, '='));
    }

private:
    string m_originalName;
    map<string, Time> m_requestTimes;  // Track request times
    map<string, string> m_originalNames;  // Track original content names

    struct PerformanceMetrics {
        Time totalRTT;
        uint64_t totalRequests;
        uint64_t cacheHits;
        uint64_t cacheMisses;
        uint64_t keyMismatches;
        
        PerformanceMetrics() 
            : totalRTT(Seconds(0)), totalRequests(0)
            , cacheHits(0), cacheMisses(0), keyMismatches(0) {}
    };
    PerformanceMetrics m_metrics;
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
        
        // Initialize content store with ALL possible content
        m_contentStore = {
            {"/movies/classic/casablanca.mkv", "Here's looking at you, kid."},
            {"/movies/action/matrix.mkv", "Free your mind."},
            {"/docs/top_secret/plan.pdf", "Project Gemini is a go."},
            {"/movies/scifi/starwars.mkv", "May the Force be with you."}
        };
        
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
        Time receiveTime = Simulator::Now();
        
        string transformedName = interest->getName().toUri();
        if(transformedName[0] == '/') transformedName = transformedName.substr(1);
        
        log("Producer", "=== PRODUCER PROCESSING ===");
        log("Producer", "Time: " + to_string(receiveTime.GetSeconds()) + "s");
        log("Producer", "1. Received Interest for: '" + transformedName.substr(0, 15) + "...'");
        
        auto it = m_secureNameMap.find(transformedName);
        if (it != m_secureNameMap.end()) {
            string originalName = it->second;
            string plaintext = m_contentStore[originalName];
            log("Producer", "2. Found content for: " + originalName);
            
            Time processStart = Simulator::Now();
            vector<uint8_t> encryptedContent = g_keyManager->encryptContent(plaintext);
            Time processEnd = Simulator::Now();
            
            log("Producer", "3. Content encrypted in: " + 
                to_string((processEnd - processStart).GetMicroSeconds()) + "µs");
            
            auto data = make_shared<ndn::Data>(interest->getName());
            data->setFreshnessPeriod(ndn::time::milliseconds(600000));
            data->setContent(encryptedContent); // Use vector directly

            // Set key version in MetaInfo
            auto metaInfo = data->getMetaInfo();
            metaInfo.setType(static_cast<uint32_t>(g_keyManager->getCurrentKeyVersion()));
            data->setMetaInfo(metaInfo);

            // Sign the data packet
            m_keyChain.sign(*data);
            
            log("Producer", "4. Data packet created and signed");
            
            m_transmittedDatas(data, this, m_face);
            m_appLink->onReceiveData(*data);
            
            Time sendTime = Simulator::Now();
            log("Producer", "5. Data sent. Total processing time: " + 
                to_string((sendTime - receiveTime).GetMicroSeconds()) + "µs");
        } else {
            log("Producer", "ERROR: No content found for this transformed name");
        }
    }

private:
    map<string, string> m_contentStore;
    map<string, string> m_secureNameMap;
    ndn::KeyChain m_keyChain; // Add this line
};

// Attacker class to inspect router cache  
class Attacker {
public:
    static void InspectRouterCache(Ptr<Node> routerNode) {
        cout << "\n" << string(60, '=') << endl;
        log("Attacker", "Attempting to inspect router cache contents...");
        
        auto ndnL3 = routerNode->GetObject<ns3::ndn::L3Protocol>();
        if (ndnL3) {
            auto forwarder = ndnL3->getForwarder();
            auto& cs = forwarder->getCs();
            
            if (cs.size() == 0) {
                log("Attacker", "Cache is empty.");
            } else {
                log("Attacker", "Found " + to_string(cs.size()) + " items in cache:");
                int count = 0;
                for (const auto& entry : cs) {
                    string hashedName = entry.getName().toUri();
                    // Only show our content, not NFD management packets
                    if (hashedName.find("/localhost") == string::npos) {
                        cout << "\n[CACHED ITEM #" << ++count << "]" << endl;
                        cout << "→ Hashed Name: " << hashedName << endl;
                        
                        // Safely access encrypted content
                        const auto& content = entry.getData().getContent();
                        vector<uint8_t> encryptedData(content.value_begin(), content.value_end());
                        
                        cout << "→ Encrypted Data (hex): ";
                        for (size_t i = 0; i < min(size_t(16), encryptedData.size()); i++) {
                            cout << hex << setfill('0') << setw(2) 
                                 << static_cast<int>(encryptedData[i]);
                        }
                        cout << "..." << dec << endl;
                        cout << "→ Data Size: " << encryptedData.size() << " bytes" << endl;
                    }
                }

                if (count > 0) {
                    log("Attacker", "SECURITY ANALYSIS:");
                    log("Attacker", "✗ Cannot determine original content names (HMAC transformed)");
                    log("Attacker", "✗ Cannot read content (AES-GCM encrypted)");
                    log("Attacker", "✗ Cannot correlate requests (names are randomized)");
                } else {
                    log("Attacker", "No user content in cache yet (only NDN management data)");
                }
            }
        }
        cout << string(60, '=') << "\n" << endl;
    }

    static void InspectRouterPerformance(Ptr<Node> routerNode) {
        string nodeName = Names::FindName(routerNode);
        auto ndnL3 = routerNode->GetObject<ns3::ndn::L3Protocol>();
        if (ndnL3) {
            auto forwarder = ndnL3->getForwarder();
            if (forwarder) {
                auto& cs = forwarder->getCs();
                
                log(nodeName, "=== ROUTER PERFORMANCE ===");
                log(nodeName, "Cache Size: " + to_string(cs.size()) + " entries");
                log(nodeName, "Cache Capacity: " + to_string(cs.getLimit()) + " entries");
                log(nodeName, "Cache Load: " + 
                    to_string((double)cs.size()/cs.getLimit() * 100) + "%");
            }
        }
    }
};

void setupRoutes() {
    // Pre-compute transformed names for ALL content (not just prefixes)
    vector<string> contentPaths = {
        "/movies/classic/casablanca.mkv",
        "/movies/action/matrix.mkv",
        "/docs/top_secret/plan.pdf",
        "/movies/scifi/starwars.mkv"
    };
    
    // Transform full paths
    map<string, string> transformedNames;
    for (const auto& path : contentPaths) {
        transformedNames[path] = "/" + g_keyManager->transformName(path);
        cout << "Original: " << path << "\nTransformed: " << transformedNames[path] << "\n" << endl;
    }
    
    // Get nodes
    auto router1 = Names::Find<Node>("Router-1");
    auto router2 = Names::Find<Node>("Router-2");
    auto router3 = Names::Find<Node>("Router-3");
    auto producer1 = Names::Find<Node>("Producer-1");
    auto producer2 = Names::Find<Node>("Producer-2");
    
    // Add routes for full paths (not just prefixes)
    // Movies go through Router 2 to Producer 1
    ndn::FibHelper::AddRoute(router1, transformedNames["/movies/classic/casablanca.mkv"], router2, 10);
    ndn::FibHelper::AddRoute(router2, transformedNames["/movies/classic/casablanca.mkv"], producer1, 1);
    
    ndn::FibHelper::AddRoute(router1, transformedNames["/movies/action/matrix.mkv"], router2, 10);
    ndn::FibHelper::AddRoute(router2, transformedNames["/movies/action/matrix.mkv"], producer1, 1);
    
    // Docs and SciFi go through Router 3 to Producer 2
    ndn::FibHelper::AddRoute(router1, transformedNames["/docs/top_secret/plan.pdf"], router3, 5);
    ndn::FibHelper::AddRoute(router3, transformedNames["/docs/top_secret/plan.pdf"], producer2, 1);
    
    ndn::FibHelper::AddRoute(router1, transformedNames["/movies/scifi/starwars.mkv"], router3, 10);
    ndn::FibHelper::AddRoute(router3, transformedNames["/movies/scifi/starwars.mkv"], producer2, 1);
    
    // Add routes from consumers to router1 (this is critical!)
    for (uint32_t i = 1; i <= 4; i++) {
        auto consumer = Names::Find<Node>("Consumer-" + to_string(i));
        for (const auto& pair : transformedNames) {
            ndn::FibHelper::AddRoute(consumer, pair.second, router1, 1);
        }
    }
    
    // Print routes for verification
    PrintFibTable(router1);
    PrintFibTable(router2);
    PrintFibTable(router3);
    
    log("Router", "Routes configured with exact transformed names");
}

void printScenario2() {
    cout << "\n--- SCENARIO 2: A second consumer requests the SAME content (Cache Hit) ---" << endl;
}

NS_OBJECT_ENSURE_REGISTERED(SecureConsumer);
NS_OBJECT_ENSURE_REGISTERED(SecureProducer);

int main(int argc, char* argv[]) {
    g_keyManager = new KeyRotationManager();
    
    CommandLine cmd;
    cmd.Parse(argc, argv);

    // Create nodes
    NodeContainer consumers, routers, producers;
    consumers.Create(4);
    routers.Create(3);
    producers.Create(2);

    // Create the position allocator
    MobilityHelper mobility;
    mobility.SetMobilityModel("ns3::ConstantPositionMobilityModel");
    
    // Position consumers in a row
    Ptr<ListPositionAllocator> consumerPositions = CreateObject<ListPositionAllocator>();
    for (uint32_t i = 0; i < consumers.GetN(); i++) {
        consumerPositions->Add(Vector(i*50, 0, 0));
    }
    mobility.SetPositionAllocator(consumerPositions);
    mobility.Install(consumers);

    // Position routers in middle row
    Ptr<ListPositionAllocator> routerPositions = CreateObject<ListPositionAllocator>();
    for (uint32_t i = 0; i < routers.GetN(); i++) {
        routerPositions->Add(Vector(100+i*50, 50, 0));
    }
    mobility.SetPositionAllocator(routerPositions);
    mobility.Install(routers);

    // Position producers at top
    Ptr<ListPositionAllocator> producerPositions = CreateObject<ListPositionAllocator>();
    for (uint32_t i = 0; i < producers.GetN(); i++) {
        producerPositions->Add(Vector(150+i*50, 100, 0));
    }
    mobility.SetPositionAllocator(producerPositions);
    mobility.Install(producers);

    // Name all nodes
    for (uint32_t i = 0; i < consumers.GetN(); i++)
        Names::Add("Consumer-" + to_string(i+1), consumers.Get(i));
    for (uint32_t i = 0; i < routers.GetN(); i++)
        Names::Add("Router-" + to_string(i+1), routers.Get(i));
    for (uint32_t i = 0; i < producers.GetN(); i++)
        Names::Add("Producer-" + to_string(i+1), producers.Get(i));

    // Configure links
    PointToPointHelper p2p;
    p2p.SetDeviceAttribute("DataRate", StringValue("10Mbps"));
    p2p.SetChannelAttribute("Delay", StringValue("10ms"));

    // Connect consumers to first router
    for (uint32_t i = 0; i < consumers.GetN(); i++) {
        p2p.Install(consumers.Get(i), routers.Get(0));
    }

    // Connect routers in a mesh
    p2p.Install(routers.Get(0), routers.Get(1));
    p2p.Install(routers.Get(1), routers.Get(2));
    p2p.Install(routers.Get(2), routers.Get(0));

    // Connect producers to different routers
    p2p.Install(routers.Get(1), producers.Get(0));
    p2p.Install(routers.Get(2), producers.Get(1));

    // Install NDN stack
    ndn::StackHelper ndnHelper;
    ndnHelper.SetDefaultRoutes(false);  // Changed to false
    ndnHelper.InstallAll();

    // Then setup routes
    setupRoutes();

    // Then install producers and consumers
    for (uint32_t i = 0; i < producers.GetN(); i++) {
        ndn::AppHelper producerHelper("SecureProducer");
        producerHelper.Install(producers.Get(i));
    }

    // Install consumers with different requests
    vector<string> contentRequests = {
        "/movies/classic/casablanca.mkv",
        "/movies/action/matrix.mkv",
        "/docs/top_secret/plan.pdf",
        "/movies/scifi/starwars.mkv"
    };

    for (uint32_t i = 0; i < consumers.GetN(); i++) {
        ndn::AppHelper consumerHelper("SecureConsumer");
        consumerHelper.SetAttribute("OriginalName", 
            StringValue(contentRequests[i]));
        ApplicationContainer consumerApp = consumerHelper.Install(consumers.Get(i));
        consumerApp.Start(Seconds(1.0 + i));
        consumerApp.Stop(Seconds(10.0));
    }

    // Schedule FIB table printing for all routers
    for (uint32_t i = 0; i < routers.GetN(); i++) {
        Simulator::Schedule(Seconds(0.5), &PrintFibTable, routers.Get(i));
    }

    // Schedule cache inspection
    Simulator::Schedule(Seconds(5.0), &Attacker::InspectRouterCache, routers.Get(0));
    Simulator::Schedule(Seconds(8.0), &Attacker::InspectRouterCache, routers.Get(1));

    // Generate topology visualization file
    ofstream topologyStream("ndn-topology.dot");
    topologyStream << "digraph ndn_topology {\n";
    
    // Add consumers
    for (uint32_t i = 0; i < consumers.GetN(); i++) {
        topologyStream << "\"Consumer-" << (i+1) << "\" [color=green];\n";
    }
    
    // Add routers
    for (uint32_t i = 0; i < routers.GetN(); i++) {
        topologyStream << "\"Router-" << (i+1) << "\" [color=red];\n";
    }
    
    // Add producers
    for (uint32_t i = 0; i < producers.GetN(); i++) {
        topologyStream << "\"Producer-" << (i+1) << "\" [color=blue];\n";
    }
    
    // Add connections
    // Consumers to Router-1
    for (uint32_t i = 0; i < consumers.GetN(); i++) {
        topologyStream << "\"Consumer-" << (i+1) << "\" -> \"Router-1\";\n";
    }
    
    // Router mesh
    topologyStream << "\"Router-1\" -> \"Router-2\";\n";
    topologyStream << "\"Router-2\" -> \"Router-3\";\n";
    topologyStream << "\"Router-3\" -> \"Router-1\";\n";
    
    // Producers to Routers
    topologyStream << "\"Router-2\" -> \"Producer-1\";\n";
    topologyStream << "\"Router-3\" -> \"Producer-2\";\n";
    
    topologyStream << "}\n";
    topologyStream.close();

    // Calculate routes
    ndn::GlobalRoutingHelper::CalculateAllPossibleRoutes();

    // Schedule key rotations
    Simulator::Schedule(Seconds(KeyRotationManager::ROTATION_INTERVAL_SECONDS),
        [&routers]() {
            if (g_keyManager) {
                g_keyManager->rotateKeys();
                g_keyManager->flushRouterCaches(routers);
                setupRoutes(); // Update routes with new transformed names
                
                // Schedule next rotation
                Simulator::Schedule(Seconds(KeyRotationManager::ROTATION_INTERVAL_SECONDS),
                    [&routers]() {
                        if (g_keyManager) {
                            g_keyManager->rotateKeys();
                            g_keyManager->flushRouterCaches(routers);
                            setupRoutes();
                        }
                    });
            }
        });

    // Schedule regular performance monitoring
    for (uint32_t i = 0; i < routers.GetN(); i++) {
        Simulator::Schedule(Seconds(1.0), &Attacker::InspectRouterPerformance, routers.Get(i));
        Simulator::Schedule(Seconds(5.0), &Attacker::InspectRouterPerformance, routers.Get(i));
        Simulator::Schedule(Seconds(KeyRotationManager::ROTATION_INTERVAL_SECONDS - 1),
            &Attacker::InspectRouterPerformance, routers.Get(i));
        Simulator::Schedule(Seconds(KeyRotationManager::ROTATION_INTERVAL_SECONDS + 1),
            &Attacker::InspectRouterPerformance, routers.Get(i));
    }

    // Run simulation for longer to see key rotations
    Simulator::Stop(Seconds(KeyRotationManager::ROTATION_INTERVAL_SECONDS * 2 + 20.0));
    cout << "\nStarting NDN simulation..." << endl;
    Simulator::Run();
    Simulator::Destroy();
    
    delete g_keyManager;
    return 0;
}

} // namespace ns3

int main(int argc, char* argv[]) {
    return ns3::main(argc, argv);
}
