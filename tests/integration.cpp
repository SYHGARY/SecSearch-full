// Runs only against an explicitly selected, already initialized test database.
#include "database/dao.h"
#include "database/runtime_config.h"
#include "crypto/key_manager.h"
#include "crypto/sm4_cipher.h"
#include "query/query_service.h"
#include "audit/index_rebuilder.h"
#include <hitls/crypto/crypt_eal_init.h>
#include <hitls/crypto/crypt_errno.h>
#include <iostream>
#include <thread>
#include <atomic>
#include <algorithm>
#include <chrono>
#include <future>

void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
    std::cout << "PASS " << message << '\n';
}
bool includes(const std::vector<query::FullRecord>& rows, int64_t id) {
    return std::any_of(rows.begin(),rows.end(),[&](const auto& r){return r.id==id;});
}
int main() {
    using namespace database;
    std::string db = envOr("SECSEARCH_DB", "");
    if (envOr("SECSEARCH_RUN_INTEGRATION", "") != "YES" || db.rfind("secsearch_test",0)!=0) {
        std::cout << "SKIP: set SECSEARCH_RUN_INTEGRATION=YES and SECSEARCH_DB=secsearch_test...\n";
        return 77;
    }
    if (CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) != CRYPT_SUCCESS) return 1;
    int exitCode = 0;
    ConnectionPool pool;
    std::vector<int64_t> inserted;
    try {
        pool.init(envOr("SECSEARCH_HOST","127.0.0.1"),envOr("SECSEARCH_USER","secsearch"),
                  envOr("SECSEARCH_PASSWORD",""),db,portFromEnv(),12);
        {
            DAO dao(&pool);
            crypto::KeyManager keys;
            std::vector<unsigned char> kek(16,0x11), enc(16,0xa0), idx(16,0xb0), tag(16,0xc0);
            keys.init(kek);
            keys.loadKeys(crypto::Sm4Cipher::encrypt(enc,kek),crypto::Sm4Cipher::encrypt(idx,kek),
                          crypto::Sm4Cipher::encrypt(tag,kek));
            query::QueryService service(dao,keys);
            auto exact = [&](const std::string& v,FieldType f){return service.exactQuery(v,f,keys.getIndexKey(),keys.getEncryptionKey(),keys.getTagKey());};
            auto fuzzy = [&](const std::string& v,FieldType f){return service.fuzzyQuery(v,f,keys.getIndexKey(),keys.getEncryptionKey(),keys.getTagKey());};
            auto add = [&](PlainData d){auto id=dao.insertData(d,keys.getEncryptionKey(),keys.getIndexKey(),keys.getTagKey(),keys.getEncryptionVersion());inserted.push_back(id);return id;};
            auto first=add({"张三","13811111111","武汉市洪山区关山大道"});
            auto second=add({"张","13922222222","武汉市武昌区"});
            require(includes(exact("张三",FieldType::NAME),first),"Exact Chinese query");
            require(includes(exact("张",FieldType::NAME),second),"Single-character exact query");
            require(includes(fuzzy("1111",FieldType::PHONE),first),"Repeated byte-bigram query");
            require(includes(fuzzy("洪山区",FieldType::ADDRESS),first),"Chinese substring query");
            bool shortRejected=false;
            try{fuzzy("张",FieldType::NAME);}catch(const std::exception&){shortRejected=true;}
            require(shortRejected,"Single-character fuzzy query rejected");
            keys.rotateTagKey();
            auto third=add({"李四","13733333333","上海市浦东新区"});
            require(includes(exact("李四",FieldType::NAME),third) && includes(exact("张三",FieldType::NAME),first),
                    "Independent Tag rotation: old and new rows queryable");
            // Tamper only a row created by this test. The complete row must be rejected.
            std::string sql="UPDATE sensitive_data SET phone_tag=REPEAT('0',64) WHERE id="+std::to_string(first);
            require(mysql_query(dao.getConnection(),sql.c_str())==0,"Write test Tag corruption");
            std::this_thread::sleep_for(std::chrono::milliseconds(1100));
            require(!includes(exact("张三",FieldType::NAME),first),"Query rejects row with a failed non-selected field Tag");
            keys.rotateEncryptionKey();
            auto fourth=add({"王五","13644444444","深圳市南山区"});
            require(includes(exact("王五",FieldType::NAME),fourth),"Independent encryption rotation");
            keys.rotateIndexKey();
            rebuild::IndexRebuilder rebuilder(dao,keys);
            auto task=dao.createRebuildTask(1,third,fourth);
            rebuilder.runTask(task,2);
            require(dao.getRebuildTaskStatus(task).status==2,"Index rebuild across encryption versions");
            require(includes(exact("李四",FieldType::NAME),third),"Rebuilt index queryable");
            std::atomic<int> successes{0};
            std::vector<std::thread> threads;
            for(int i=0;i<8;++i) threads.emplace_back([&]{
                try {
                    DAO localDao(&pool); // DAO owns a connection: one DAO per request thread.
                    query::QueryService localService(localDao,keys);
                    auto rows=localService.exactQuery("李四",FieldType::NAME,keys.getIndexKey(),keys.getEncryptionKey(),keys.getTagKey());
                    if(includes(rows,third)) ++successes;
                } catch(const std::exception& e) {std::cerr<<e.what()<<'\n';}
            });
            for(auto& thread:threads) thread.join();
            require(successes==8,"Eight concurrent independent query callers");
            query::QueryService updatedService(dao,keys);
            require(dao.updateData(third,{"李六","13555555555","北京市海淀区"},keys.getEncryptionKey(),
                keys.getIndexKey(),keys.getTagKey(),keys.getEncryptionVersion()),"Update existing record");
            auto oldName=updatedService.exactQuery("李四",FieldType::NAME,keys.getIndexKey(),keys.getEncryptionKey(),keys.getTagKey());
            auto newName=updatedService.exactQuery("李六",FieldType::NAME,keys.getIndexKey(),keys.getEncryptionKey(),keys.getTagKey());
            require(!includes(oldName,third) && includes(newName,third),"Update removes old and installs new exact index");
            require(dao.deleteData(third) && !dao.deleteData(third),"Delete reports missing record accurately");
            require(!dao.updateData(third,{"无记录","0000","无记录"},keys.getEncryptionKey(),keys.getIndexKey(),
                keys.getTagKey(),keys.getEncryptionVersion()),"Update reports missing record accurately");
            for(auto id:inserted) dao.deleteData(id);
            inserted.clear();
            // Delete only this test's rebuild task.
            sql="DELETE FROM index_rebuild_task WHERE id="+std::to_string(task);
            require(mysql_query(dao.getConnection(),sql.c_str())==0,"Clean own rebuild task");
        }
        // Real-connection checks for pool contention and shutdown.
        {
            ConnectionPool single;
            auto initSingle = [&] { single.init(envOr("SECSEARCH_HOST","127.0.0.1"),
                envOr("SECSEARCH_USER","secsearch"),envOr("SECSEARCH_PASSWORD",""),db,portFromEnv(),1); };
            initSingle();
            auto held = single.getConnection();
            auto waiting = std::async(std::launch::async,[&] {
                auto connection=single.getConnection(std::chrono::seconds(1));
                return connection->get()!=nullptr;
            });
            require(waiting.wait_for(std::chrono::milliseconds(30))==std::future_status::timeout,
                    "Exhausted pool waits for a returned connection");
            held.reset();
            require(waiting.get(),"Returned connection wakes waiter");
            held=single.getConnection();
            bool timedOut=false;
            try {single.getConnection(std::chrono::milliseconds(20));} catch(const std::exception&){timedOut=true;}
            require(timedOut,"Exhausted pool respects timeout");
            auto shutdownWaiter=std::async(std::launch::async,[&] {
                try{single.getConnection(std::chrono::seconds(1));}catch(const std::exception&){return true;}
                return false;
            });
            single.closeAll();
            require(shutdownWaiter.get(),"Pool shutdown rejects or wakes waiting borrowers");
            held.reset();
            initSingle();
            {auto connection=single.getConnection();require(connection->get()!=nullptr,"Pool can reinitialize after all guards return");}
            single.closeAll();
        }
        {
            auto lifetime=std::make_unique<ConnectionPool>();
            lifetime->init(envOr("SECSEARCH_HOST","127.0.0.1"),envOr("SECSEARCH_USER","secsearch"),
                envOr("SECSEARCH_PASSWORD",""),db,portFromEnv(),1);
            auto held=lifetime->getConnection();
            lifetime.reset();
            held.reset();
            require(true,"Guard can safely outlive its closed pool");
        }
        pool.closeAll();
    } catch(const std::exception& e) {
        std::cerr<<"FAIL "<<e.what()<<'\n'; exitCode=1;
        try { DAO cleanup(&pool); for(auto id:inserted) cleanup.deleteData(id); } catch(...) {}
    }
    pool.closeAll();
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
    return exitCode;
}
