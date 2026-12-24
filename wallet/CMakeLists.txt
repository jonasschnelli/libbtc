# btc_wallet: receives bitcoins, stored in one file (experimental, not for real funds). Part of
# libbtc, so the functions and options come from the CMakeLists.txt in the directory above.

# The default format of the file needs nothing but the core. SQLite is optional
SET(WALLET_SQLITE_SOURCES "")
SET(WALLET_PC_LIBS "")
IF(WITH_SQLITE)
    FIND_LIBRARY(SQLITE3 sqlite3 REQUIRED)
    FIND_PATH(SQLITE3_INCLUDE_DIR sqlite3.h REQUIRED)
    SET(WALLET_SQLITE_SOURCES src/store_sqlite.c)
    SET(WALLET_PC_LIBS "-lsqlite3")
ENDIF()

LIBBTC_ADD_LIBRARY(btc_wallet
    DESCRIPTION "Wallet on top of libbtc (experimental, not for real funds)"
    REQUIRES "libbtc"
    LIBS_PRIVATE "${WALLET_PC_LIBS}"
    HEADERS include/btc/wallet.h
    SOURCES
        src/logdb.c
        src/store_logdb.c
        src/wallet.c
        ${WALLET_SQLITE_SOURCES}
)
TARGET_INCLUDE_DIRECTORIES(btc_wallet PRIVATE ${PROJECT_SOURCE_DIR}/src) # crypto_common.h
TARGET_LINK_LIBRARIES(btc_wallet PUBLIC btc)
IF(WITH_SQLITE)
    TARGET_COMPILE_DEFINITIONS(btc_wallet PRIVATE WITH_SQLITE=1)
    TARGET_INCLUDE_DIRECTORIES(btc_wallet PRIVATE ${SQLITE3_INCLUDE_DIR})
    TARGET_LINK_LIBRARIES(btc_wallet PRIVATE ${SQLITE3})
ENDIF()

IF(WITH_FUZZ)
    LIBBTC_ADD_FUZZ_TARGET(wallet btc_wallet)
ENDIF()

IF(USE_TESTS)
    LIBBTC_ADD_UNIT_TESTS(tests_wallet btc_wallet
        ${PROJECT_SOURCE_DIR}/test/alloc_count.c
        test/logdb_tests.c
        test/unittester_wallet.c
        test/wallet_tests.c
    )
    # the tests damage files, and use internal functions of the library
    TARGET_INCLUDE_DIRECTORIES(tests_wallet PRIVATE src ${PROJECT_SOURCE_DIR}/src)
    IF(WITH_SQLITE)
        TARGET_COMPILE_DEFINITIONS(tests_wallet PRIVATE WITH_SQLITE=1)
        TARGET_INCLUDE_DIRECTORIES(tests_wallet PRIVATE ${SQLITE3_INCLUDE_DIR})
        TARGET_LINK_LIBRARIES(tests_wallet PRIVATE ${SQLITE3})
    ENDIF()
ENDIF()
