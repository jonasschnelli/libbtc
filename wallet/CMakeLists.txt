# btc_wallet: experimental, not for real funds. Part of libbtc, so the functions and
# options come from the CMakeLists.txt in the directory above.

LIBBTC_ADD_LIBRARY(btc_wallet
    DESCRIPTION "Wallet on top of libbtc (experimental, not for real funds)"
    REQUIRES "libbtc"
    HEADERS include/btc/wallet.h
    SOURCES src/wallet.c
)
TARGET_INCLUDE_DIRECTORIES(btc_wallet PRIVATE ${PROJECT_SOURCE_DIR}/src) # crypto_common.h
TARGET_LINK_LIBRARIES(btc_wallet PUBLIC btc)

IF(USE_TESTS)
    LIBBTC_ADD_UNIT_TESTS(tests_wallet btc_wallet
        test/unittester_wallet.c
        test/wallet_tests.c
    )
ENDIF()
