# btc_wallet: receives bitcoins, stored in one file (experimental, not for real funds). Part of
# libbtc, so the functions and options come from the CMakeLists.txt in the directory above.

FIND_LIBRARY(SQLITE3 sqlite3 REQUIRED)
FIND_PATH(SQLITE3_INCLUDE_DIR sqlite3.h REQUIRED)

LIBBTC_ADD_LIBRARY(btc_wallet
    DESCRIPTION "Wallet on top of libbtc (experimental, not for real funds)"
    REQUIRES "libbtc"
    LIBS_PRIVATE "-lsqlite3"
    HEADERS include/btc/wallet.h
    SOURCES
        src/logdb.c
        src/store_logdb.c
        src/store_sqlite.c
        src/wallet.c
)
TARGET_INCLUDE_DIRECTORIES(btc_wallet PRIVATE
    ${SQLITE3_INCLUDE_DIR}
    ${PROJECT_SOURCE_DIR}/src) # crypto_common.h
TARGET_LINK_LIBRARIES(btc_wallet PUBLIC btc PRIVATE ${SQLITE3})

IF(USE_TESTS)
    LIBBTC_ADD_UNIT_TESTS(tests_wallet btc_wallet
        ${PROJECT_SOURCE_DIR}/test/alloc_count.c
        test/logdb_tests.c
        test/unittester_wallet.c
        test/wallet_tests.c
    )
    # the tests damage files, and use internal functions of the library
    TARGET_INCLUDE_DIRECTORIES(tests_wallet PRIVATE src ${PROJECT_SOURCE_DIR}/src ${SQLITE3_INCLUDE_DIR})
    TARGET_LINK_LIBRARIES(tests_wallet PRIVATE ${SQLITE3})
ENDIF()
