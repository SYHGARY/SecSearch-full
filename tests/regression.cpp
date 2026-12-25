#include "crypto/utils.h"
#include "crypto/sm4_cipher.h"
#include "crypto/hmac_sm3.h"
#include "crypto/key_manager.h"
#include "decrypt/batch_decryptor.h"
#include "audit/audit_logger.h"
#include <hitls/crypto/crypt_eal_init.h>
#include <hitls/crypto/crypt_errno.h>
#include <atomic>
#include <iostream>
#include <mutex>
#include <set>
#include <thread>
#include <stdexcept>

namespace {
int checks = 0;
void require(bool ok, const char* label) {
    ++checks;
    if (!ok) throw std::runtime_error(label);
    std::cout << "PASS " << label << '\n';
}
template<class F> bool throws(F f) { try { f(); } catch (const std::exception&) { return true; } return false; }
}
int main() {
    if (CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) != CRYPT_SUCCESS) return 1;
    try {
        std::vector<std::string> input{"", "f", "fo", "foo", "foob", "fooba", "foobar"};
        std::vector<std::string> encoded{"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
        for (size_t i=0; i<input.size(); ++i) {
            std::vector<unsigned char> bytes(input[i].begin(), input[i].end());
            require(crypto::base64Encode(bytes) == encoded[i] && crypto::base64Decode(encoded[i]) == bytes,
                    "RFC4648 Base64 vector");
        }
        require(crypto::utf8Length("张三") == 2 && crypto::utf8Length("A😀中") == 3, "UTF-8 counts code points");
        require(throws([] { crypto::utf8Length(std::string("\xc0\x80",2)); }) &&
                throws([] { crypto::utf8Length(std::string("\xe4\xb8",2)); }), "Invalid UTF-8 rejected");
        std::vector<unsigned char> kek(16,0x11), enc(16,0xa0), idx(16,0xb0), tag(16,0xc0);
        crypto::KeyManager manager;
        manager.init(kek);
        manager.loadKeys(crypto::Sm4Cipher::encrypt(enc,kek), crypto::Sm4Cipher::encrypt(idx,kek),
                         crypto::Sm4Cipher::encrypt(tag,kek));
        for (size_t n : {size_t(0),size_t(1),size_t(15),size_t(16),size_t(17),size_t(1024)}) {
            std::vector<unsigned char> value(n,0x41);
            auto cipher = crypto::Sm4Cipher::encrypt(value,enc);
            require(crypto::Sm4Cipher::decrypt(cipher,enc) == value, "SM4-CBC boundary roundtrip");
        }
        std::vector<unsigned char> bytes{'h','e','l','l','o'};
        auto cipher = crypto::Sm4Cipher::encrypt(bytes,enc);
        auto second = crypto::Sm4Cipher::encrypt(bytes,enc);
        require(cipher != second, "Fresh IV per encryption");
        auto makeRecord = [&](int64_t id) {
            return database::CipherRecord{id,cipher,crypto::HmacSm3::hmacHex(
                std::vector<unsigned char>(cipher.begin(),cipher.end()),manager.getTagKey()),database::FieldType::NAME,1};
        };
        auto old = makeRecord(1);
        manager.rotateTagKey();
        auto newer = makeRecord(2);
        require(manager.verifyCipherTag(old.cipher,old.tag) && manager.verifyCipherTag(newer.cipher,newer.tag),
                "Independent Tag rotation retains old and new verification");
        require(!manager.verifyCipherTag(old.cipher,std::string(64,'0')), "Invalid Tag rejected");
        decrypt::BatchDecryptor batch(manager,4,3);
        std::vector<database::CipherRecord> records(300,old);
        for (size_t i=0;i<records.size();++i) records[i].id = static_cast<int64_t>(i+1);
        auto output = batch.decryptRecords(records,"regression");
        bool ordered = output.size() == records.size();
        for (size_t i=0;i<output.size();++i)
            ordered = ordered && output[i].success && output[i].id == records[i].id && output[i].plaintext == "hello";
        require(ordered, "Bounded queue preserves batch order across four workers");
        auto broken = old; broken.tag[0] = broken.tag[0] == '0' ? '1' : '0';
        auto failure = batch.decryptRecords({broken},"bad-tag");
        require(!failure[0].success && failure[0].plaintext.empty(), "Failed integrity check releases no plaintext");
        require(throws([&] { batch.decryptRecords(records,"callback",nullptr,
            [](size_t,size_t) { throw std::runtime_error("callback"); }); }), "Callback exception propagates after draining");
        auto reuse = batch.decryptRecords({newer},"reuse");
        require(reuse.size()==1 && reuse[0].success && reuse[0].id==2, "Batch can be reused after callback exception");
        std::atomic<int> successes{0};
        std::thread a([&]{ if(batch.decryptRecords({old},"parallel-a")[0].id==1) ++successes; });
        std::thread c([&]{ if(batch.decryptRecords({newer},"parallel-b")[0].id==2) ++successes; });
        a.join(); c.join();
        require(successes == 2, "Concurrent calls on one decryptor do not mix results");
        require(throws([&]{ decrypt::BatchDecryptor invalid(manager,1,0); }), "Zero queue capacity rejected");
        std::set<std::string> ids;
        std::mutex idMutex;
        std::vector<std::thread> workers;
        for (int i=0;i<8;++i) workers.emplace_back([&]{
            for (int j=0;j<500;++j) {
                auto id = audit::AuditLogger::generateRequestId();
                std::lock_guard<std::mutex> lock(idMutex); ids.insert(id);
            }
        });
        for (auto& t:workers) t.join();
        require(ids.size()==4000, "Concurrent request IDs are unique in 4000 samples");
        manager.setKeyStatus(3,1,crypto::KeyStatus::DESTROYED);
        require(!manager.verifyCipherTag(old.cipher,old.tag), "Destroyed Tag key excluded from verification");
        std::cout << checks << " checks passed\n";
    } catch (const std::exception& e) {
        std::cerr << "FAIL " << e.what() << '\n';
        CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL); return 1;
    }
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL); return 0;
}
