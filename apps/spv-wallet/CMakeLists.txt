# bitcoin-wallet: connects btc_net and btc_wallet. Part of a build of libbtc with -DWITH_APPS=ON.
# It can also be built on its own, with an installed libbtc:
#   PKG_CONFIG_PATH=<prefix>/lib/pkgconfig cmake -S apps/spv-wallet -B build-wallet

IF(NOT TARGET btc_net)
    CMAKE_MINIMUM_REQUIRED(VERSION 3.13)
    PROJECT(bitcoin-wallet C)
    SET(CMAKE_C_STANDARD 99)
    SET(CMAKE_C_STANDARD_REQUIRED TRUE)
    FIND_PACKAGE(PkgConfig REQUIRED)
    PKG_CHECK_MODULES(LIBBTC REQUIRED libbtc_net libbtc_wallet)
    IF(NOT BUILD_SHARED_LIBS)
        SET(LIBBTC_KIND _STATIC) # with the libraries that libbtc needs itself
    ENDIF()
    # pkg-config only knows its name, not where it is
    FIND_PATH(LIBEVENT_INCLUDE_DIR event2/event.h REQUIRED)
    FIND_LIBRARY(LIBEVENT event_core REQUIRED)
    GET_FILENAME_COMPONENT(LIBEVENT_DIR ${LIBEVENT} DIRECTORY)
    INCLUDE_DIRECTORIES(${LIBEVENT_INCLUDE_DIR} ${LIBBTC${LIBBTC_KIND}_INCLUDE_DIRS})
    ADD_COMPILE_OPTIONS(${LIBBTC${LIBBTC_KIND}_CFLAGS_OTHER})
    LINK_DIRECTORIES(${LIBBTC${LIBBTC_KIND}_LIBRARY_DIRS} ${LIBEVENT_DIR})
    SET(WALLET_LIBRARIES ${LIBBTC${LIBBTC_KIND}_LIBRARIES})
ELSE()
    SET(WALLET_LIBRARIES btc_net btc_wallet)
ENDIF()

ADD_EXECUTABLE(bitcoin-wallet bitcoin-wallet.c password.c sync.c)
TARGET_LINK_LIBRARIES(bitcoin-wallet PRIVATE ${WALLET_LIBRARIES})
INSTALL(TARGETS bitcoin-wallet RUNTIME DESTINATION bin)

IF(USE_TESTS)
    LIBBTC_ADD_TOOL_TESTS(wallet_app_tests test/tooltests_wallet.py)
ENDIF()
