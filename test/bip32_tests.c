/**********************************************************************
 * Copyright (c) 2015 Jonas Schnelli                                  *
 * Distributed under the MIT software license, see the accompanying   *
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.*
 **********************************************************************/

#include <btc/bip32.h>

#include <btc/random.h>
#include <btc/utils.h>
#include "utest.h"

void test_bip32(void)
{
    btc_hdnode node, node2, node3, node4;
    char str[112];
    int r;
    uint8_t private_key_master[32];
    uint8_t chain_code_master[32];

    /* init m */
    btc_hdnode_from_seed(utils_hex_to_uint8("000102030405060708090a0b0c0d0e0f"), 16, &node);

    /* [Chain m] */
    memcpy(private_key_master,
           utils_hex_to_uint8("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"),
           32);
    memcpy(chain_code_master,
           utils_hex_to_uint8("873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"),
           32);
    u_assert_int_eq(node.fingerprint, 0x00000000);
    u_assert_mem_eq(node.chain_code, chain_code_master, 32);
    u_assert_mem_eq(node.private_key, private_key_master, 32);
    u_assert_mem_eq(node.public_key,
                    utils_hex_to_uint8("0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2"),
                    33);
    btc_hdnode_serialize_private(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    u_assert_mem_eq(&node, &node2, sizeof(btc_hdnode));

    btc_hdnode_get_p2pkh_address(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str, "15mKKb2eos1hWa6tisdPwwDC1a5J1y9nma");

    btc_hdnode_serialize_public(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    memcpy(&node3, &node, sizeof(btc_hdnode));
    memset(&node3.private_key, 0, 32);
    u_assert_mem_eq(&node2, &node3, sizeof(btc_hdnode));

    /* [Chain m/0'] */
    char path0[] = "m/0'";
    btc_hd_generate_key(&node, path0, private_key_master, chain_code_master, false);
    u_assert_int_eq(node.fingerprint, 0x3442193e);
    u_assert_mem_eq(node.chain_code,
                    utils_hex_to_uint8("47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141"),
                    32);
    u_assert_mem_eq(node.private_key,
                    utils_hex_to_uint8("edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"),
                    32);
    u_assert_mem_eq(node.public_key,
                    utils_hex_to_uint8("035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56"),
                    33);
    btc_hdnode_serialize_private(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    u_assert_mem_eq(&node, &node2, sizeof(btc_hdnode));

    btc_hdnode_get_p2pkh_address(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str, "19Q2WoS5hSS6T8GjhK8KZLMgmWaq4neXrh");

    btc_hdnode_serialize_public(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    memcpy(&node3, &node, sizeof(btc_hdnode));
    memset(&node3.private_key, 0, 32);
    u_assert_mem_eq(&node2, &node3, sizeof(btc_hdnode));

    /* [Chain m/0'/1] */
    char path1[] = "m/0'/1";
    btc_hd_generate_key(&node, path1, private_key_master, chain_code_master, false);
    u_assert_int_eq(node.fingerprint, 0x5c1bd648);
    u_assert_mem_eq(node.chain_code,
                    utils_hex_to_uint8("2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19"),
                    32);
    u_assert_mem_eq(node.private_key,
                    utils_hex_to_uint8("3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"),
                    32);
    u_assert_mem_eq(node.public_key,
                    utils_hex_to_uint8("03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c"),
                    33);
    btc_hdnode_serialize_private(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    u_assert_mem_eq(&node, &node2, sizeof(btc_hdnode));
    btc_hdnode_get_p2pkh_address(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str, "1JQheacLPdM5ySCkrZkV66G2ApAXe1mqLj");
    btc_hdnode_serialize_public(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    memcpy(&node3, &node, sizeof(btc_hdnode));
    memset(&node3.private_key, 0, 32);
    u_assert_mem_eq(&node2, &node3, sizeof(btc_hdnode));

    /* [Chain m/0'/1/2'] */
    char path2[] = "m/0'/1/2'";
    btc_hd_generate_key(&node, path2, private_key_master, chain_code_master, false);
    u_assert_int_eq(node.fingerprint, 0xbef5a2f9);
    u_assert_mem_eq(node.chain_code,
                    utils_hex_to_uint8("04466b9cc8e161e966409ca52986c584f07e9dc81f735db683c3ff6ec7b1503f"),
                    32);
    u_assert_mem_eq(node.private_key,
                    utils_hex_to_uint8("cbce0d719ecf7431d88e6a89fa1483e02e35092af60c042b1df2ff59fa424dca"),
                    32);
    u_assert_mem_eq(node.public_key,
                    utils_hex_to_uint8("0357bfe1e341d01c69fe5654309956cbea516822fba8a601743a012a7896ee8dc2"),
                    33);
    btc_hdnode_serialize_private(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    u_assert_mem_eq(&node, &node2, sizeof(btc_hdnode));
    btc_hdnode_get_p2pkh_address(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str, "1NjxqbA9aZWnh17q1UW3rB4EPu79wDXj7x");
    btc_hdnode_serialize_public(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    memcpy(&node3, &node, sizeof(btc_hdnode));
    memset(&node3.private_key, 0, 32);
    u_assert_mem_eq(&node2, &node3, sizeof(btc_hdnode));

    /* [Chain m/0'/1/2'/2] */
    char path3[] = "m/0'/1/2'/2";
    btc_hd_generate_key(&node, path3, private_key_master, chain_code_master, false);
    u_assert_int_eq(node.fingerprint, 0xee7ab90c);
    u_assert_mem_eq(node.chain_code,
                    utils_hex_to_uint8("cfb71883f01676f587d023cc53a35bc7f88f724b1f8c2892ac1275ac822a3edd"),
                    32);
    u_assert_mem_eq(node.private_key,
                    utils_hex_to_uint8("0f479245fb19a38a1954c5c7c0ebab2f9bdfd96a17563ef28a6a4b1a2a764ef4"),
                    32);
    u_assert_mem_eq(node.public_key,
                    utils_hex_to_uint8("02e8445082a72f29b75ca48748a914df60622a609cacfce8ed0e35804560741d29"),
                    33);
    btc_hdnode_serialize_private(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    u_assert_mem_eq(&node, &node2, sizeof(btc_hdnode));
    btc_hdnode_get_p2pkh_address(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str, "1LjmJcdPnDHhNTUgrWyhLGnRDKxQjoxAgt");
    btc_hdnode_serialize_public(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    memcpy(&node3, &node, sizeof(btc_hdnode));
    memset(&node3.private_key, 0, 32);
    u_assert_mem_eq(&node2, &node3, sizeof(btc_hdnode));

    /* [Chain m/0'/1/2'/2/1000000000] */
    char path4[] = "m/0'/1/2'/2/1000000000";
    btc_hd_generate_key(&node, path4, private_key_master, chain_code_master, false);
    u_assert_int_eq(node.fingerprint, 0xd880d7d8);
    u_assert_mem_eq(node.chain_code,
                    utils_hex_to_uint8("c783e67b921d2beb8f6b389cc646d7263b4145701dadd2161548a8b078e65e9e"),
                    32);
    u_assert_mem_eq(node.private_key,
                    utils_hex_to_uint8("471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8"),
                    32);
    u_assert_mem_eq(node.public_key,
                    utils_hex_to_uint8("022a471424da5e657499d1ff51cb43c47481a03b1e77f951fe64cec9f5a48f7011"),
                    33);
    btc_hdnode_serialize_private(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str, "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    u_assert_mem_eq(&node, &node2, sizeof(btc_hdnode));
    btc_hdnode_get_p2pkh_address(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str, "1LZiqrop2HGR4qrH1ULZPyBpU6AUP49Uam");
    btc_hdnode_serialize_public(&node, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str,
                    "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy");
    r = btc_hdnode_deserialize(str, &btc_chainparams_main, &node2);
    u_assert_int_eq(r, true);
    memcpy(&node3, &node, sizeof(btc_hdnode));
    memset(&node3.private_key, 0, 32);
    u_assert_mem_eq(&node2, &node3, sizeof(btc_hdnode));

    char str_pub_ckd[] = "xpub6LTiQPFh8tFrK56BQXuYcyam39cTXsBvudjQ7NM4EyRABPKapbm9dNe7aYQ6VNDzYHmhZYde5Pv8a6vTeQcfG3g1s7S8g1otXsK8d4qGyLs";

    r = btc_hdnode_deserialize(str_pub_ckd, &btc_chainparams_main, &node4);
    r = btc_hdnode_public_ckd(&node4, 123);
    u_assert_int_eq(r, true);
    btc_hdnode_serialize_public(&node4, &btc_chainparams_main, str, sizeof(str));
    u_assert_str_eq(str, "xpub6Mf5jT2qB3v8YP8frMBbgQ9L79UF6zXzdYbUSAwzezhEQep8w3GfBrbFGquW7T4PQXvmRh8DFEJFbm6qgsJXmT4FjNgrJL2m6YuKJRbsgUa");

    r = btc_hdnode_public_ckd(&node4, 0x80000000 + 1); // try deriving a hardened key (= must fail)
    u_assert_int_eq(r, false);

    char str_pub_ckd_tn[] = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";

    r = btc_hdnode_deserialize(str_pub_ckd_tn, &btc_chainparams_test, &node4);
    r = btc_hdnode_public_ckd(&node4, 123);
    u_assert_int_eq(r, true);
    btc_hdnode_get_p2pkh_address(&node4, &btc_chainparams_test, str, sizeof(str));
    u_assert_str_eq(str, "mp4VkLBrnetj5LkhyNqtgkBzJwRBqhTbaa");
    size_t size = sizeof(str);
    size_t sizeSmall = 55;
    r = btc_hdnode_get_pub_hex(&node4, str, &sizeSmall);
    u_assert_int_eq(r, false);
    r = btc_hdnode_get_pub_hex(&node4, str, &size);
    u_assert_int_eq(size, 66);
    u_assert_int_eq(r, true);
    u_assert_str_eq(str, "0391a9964e79f39cebf9b59eb2151b500bd462e589682d6ceebe8e15970bfebf8b");
    btc_hdnode_serialize_public(&node4, &btc_chainparams_test, str, sizeof(str));
    u_assert_str_eq(str, "tpubD8MQJFN9LVzG8pktwoQ7ApWWKLfUUhonQkeXe8gqi9tFMtMdC34g6Ntj5K6V1hdzR3to2z7dGnQbXaoZSsFkVky7TFWZjmC9Ez4Gog6ujaD");

    btc_hdnode* nodeheap;
    nodeheap = btc_hdnode_new();
    btc_hdnode* nodeheap_copy = btc_hdnode_copy(nodeheap);

    u_assert_int_eq(memcmp(nodeheap->private_key, nodeheap_copy->private_key, 32), 0);
    u_assert_int_eq(memcmp(nodeheap->public_key, nodeheap_copy->public_key, 33), 0);

    btc_hdnode_free(nodeheap);
    btc_hdnode_free(nodeheap_copy);
}

/* test vectors 1 to 3 of BIP32 */
static const struct {
    const char* seed;
    struct {
        const char* path;
        const char* xprv;
    } keys[6];
} bip32_vectors[] = {
    {"000102030405060708090a0b0c0d0e0f",
     {{"m/", "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"},
      {"m/0'", "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"},
      {"m/0h/1", "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs"},
      {"m/0H/1/2'", "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM"},
      {"m/0p/1/2'/2", "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334"},
      {"m/0'/1/2'/2/1000000000", "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76"}}},
    {"fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
     {{"m/", "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"},
      {"m/0", "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt"},
      {"m/0/2147483647'", "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9"},
      {"m/0/2147483647'/1", "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef"},
      {"m/0/2147483647'/1/2147483646'", "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc"},
      {"m/0/2147483647'/1/2147483646'/2", "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j"}}},
    /* a private key with zeros at the start */
    {"4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
     {{"m/", "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6"},
      {"m/0'", "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L"}}}};

/* the same node without its private key */
static btc_hdnode only_public(const btc_hdnode* node)
{
    btc_hdnode ret = *node;
    memset(ret.private_key, 0, sizeof(ret.private_key));
    return ret;
}

/* the error is as expected, and the child is zeroed */
static int derive_error(const btc_hdnode* parent, const char* path, btc_error expected)
{
    static const btc_hdnode zero;
    btc_hdnode child;
    memset(&child, 0xff, sizeof(child));
    return btc_hdnode_derive(parent, path, &child) == expected && memcmp(&child, &zero, sizeof(child)) == 0;
}

void test_hdnode_derive(void)
{
    btc_hdnode master, expected, node, parent;
    char str[112];

    for (size_t i = 0; i < sizeof(bip32_vectors) / sizeof(bip32_vectors[0]); i++) {
        const size_t seed_len = strlen(bip32_vectors[i].seed) / 2;
        u_assert_int_eq(btc_hdnode_from_seed(utils_hex_to_uint8(bip32_vectors[i].seed), (int)seed_len, &master), true);
        for (int to = 0; to < 6 && bip32_vectors[i].keys[to].path; to++) {
            const char* path = bip32_vectors[i].keys[to].path;
            u_assert_int_eq(btc_hdnode_derive(&master, path, &node), BTC_OK);
            u_assert_int_eq(btc_hdnode_serialize_private(&node, &btc_chainparams_main, str, sizeof(str)), true);
            u_assert_str_eq(str, bip32_vectors[i].keys[to].xprv);
            expected = node;

            /* from every key on the way to it, which has the wrong depth with btc_hd_generate_key */
            for (int from = 0; from <= to; from++) {
                char rest[64] = "m/";
                if (from < to) {
                    /* remove the first "from" indexes */
                    const char* p = path + 2;
                    for (int skip = 0; skip < from; skip++)
                        p = strchr(p, '/') + 1;
                    strcat(rest, p);
                }
                u_assert_int_eq(btc_hdnode_deserialize(bip32_vectors[i].keys[from].xprv, &btc_chainparams_main, &parent), true);
                u_assert_int_eq(btc_hdnode_derive(&parent, rest, &node), BTC_OK);
                u_assert_mem_eq(&node, &expected, sizeof(node));

                /* the public key, unless there is a hardened one */
                const btc_hdnode public_parent = only_public(&parent);
                if (strpbrk(rest, "'hHp")) {
                    u_assert_int_eq(derive_error(&public_parent, rest, BTC_ERR_NO_KEY), 1);
                } else {
                    const btc_hdnode public_expected = only_public(&expected);
                    u_assert_int_eq(btc_hdnode_derive(&public_parent, rest, &node), BTC_OK);
                    u_assert_mem_eq(&node, &public_expected, sizeof(node));
                }
            }
        }
    }

    /* one level with the text before and after it */
    static const struct {
        const char* path;
        const char* expected;
    } children[] = {
        {"m/", "xprv9s21ZrQH143K2JF8RafpqtKiTbsbaxEeUaMnNHsm5o6wCW3z8ySyH4UxFVSfZ8n7ESu7fgir8imbZKLYVBxFPND1pniTZ81vKfd45EHKX73"},
        {"m/1", "xprv9tzRNW1ZnrURGVu66TgodMCdZfYms8dVapp4q24RswKY7hChXwrdnbyEFpfz26yVJh5h4zgBWiJ2nD8Qj3oGjjVNtyTFZFUrWQiYwwAfYdg"},
        {"m/1'", "xprv9tzRNW1i8X1PSWBU8w1T7f8xCejSahmGsBLXi2XUqJPF7gLpn99mnuUK9jUKUP9hZbi5bbMCcHKi7MceLJ2ya3ArinuB3rDgcUnSzks1iWk"}};
    for (size_t i = 0; i < sizeof(children) / sizeof(children[0]); i++) {
        char text[112];
        u_assert_int_eq(btc_hdnode_deserialize(children[0].expected, &btc_chainparams_main, &parent), true);
        u_assert_int_eq(btc_hdnode_derive(&parent, children[i].path, &node), BTC_OK);
        u_assert_int_eq(btc_hdnode_serialize_private(&node, &btc_chainparams_main, text, sizeof(text)), true);
        u_assert_str_eq(text, children[i].expected);
    }

    /* the same node for both */
    u_assert_int_eq(btc_hdnode_derive(&master, "m/1/2", &expected), BTC_OK);
    node = master;
    u_assert_int_eq(btc_hdnode_derive(&node, "m/1/2", &node), BTC_OK);
    u_assert_mem_eq(&node, &expected, sizeof(node));

    static const char* invalid[] = {"", "m", "n/1", "1", "/1", "m//", "m/1//2", "m/x", "m/1x", "m/-1", "m/ 1", "m/1''", "m/2147483648", "m/2147483648'", "m/99999999999999999999"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
        u_assert_int_eq(derive_error(&master, invalid[i], BTC_ERR_INVALID_ARGUMENT), 1);
    u_assert_int_eq(derive_error(&master, NULL, BTC_ERR_INVALID_ARGUMENT), 1);
    u_assert_int_eq(derive_error(NULL, "m/1", BTC_ERR_INVALID_ARGUMENT), 1);
    u_assert_int_eq(btc_hdnode_derive(&master, "m/1", NULL), BTC_ERR_INVALID_ARGUMENT);

    /* the depth is stored in one byte */
    node = master;
    node.depth = BTC_BIP32_MAX_DEPTH - 1;
    u_assert_int_eq(btc_hdnode_derive(&node, "m/1", &parent), BTC_OK);
    u_assert_int_eq(parent.depth, BTC_BIP32_MAX_DEPTH);
    u_assert_int_eq(btc_hdnode_derive(&parent, "m/", &node), BTC_OK);
    u_assert_int_eq(derive_error(&parent, "m/1", BTC_ERR_INVALID_ARGUMENT), 1);
    parent = only_public(&parent);
    u_assert_int_eq(derive_error(&parent, "m/1", BTC_ERR_INVALID_ARGUMENT), 1);

    /* no node at all, and a key that isn't on the curve */
    memset(&node, 0, sizeof(node));
    u_assert_int_eq(derive_error(&node, "m/", BTC_ERR_INVALID_KEY), 1);
    u_assert_int_eq(derive_error(&node, "m/1", BTC_ERR_INVALID_KEY), 1);
    node = only_public(&master);
    memset(node.public_key + 1, 0xff, 32);
    u_assert_int_eq(derive_error(&node, "m/", BTC_ERR_INVALID_KEY), 1);
    node = master;
    memset(node.private_key, 0xff, 32);
    u_assert_int_eq(derive_error(&node, "m/1", BTC_ERR_INVALID_KEY), 1);
}

static void random_fail_init(void) {}

static bool random_fail_bytes(uint8_t* buf, uint32_t len, const uint8_t update_seed)
{
    (void)update_seed;
    memset(buf, 0xaa, len);
    return false;
}

void test_hdnode_generate(void)
{
    static const btc_hdnode zero;
    const btc_rnd_mapper failing = {random_fail_init, random_fail_bytes};
    btc_hdnode a, b;
    char str[112];

    u_assert_int_eq(btc_hdnode_generate(&a), BTC_OK);
    u_assert_int_eq(btc_hdnode_generate(&b), BTC_OK);
    u_assert_int_eq(memcmp(a.private_key, b.private_key, sizeof(a.private_key)) != 0, true);
    u_assert_int_eq(a.depth == 0 && a.fingerprint == 0 && a.child_num == 0, true);
    /* a complete key: this checks the private key, and calculates the public one again */
    u_assert_int_eq(btc_hdnode_serialize_private(&a, &btc_chainparams_test, str, sizeof(str)), true);
    u_assert_int_eq(btc_hdnode_deserialize(str, &btc_chainparams_test, &b), true);
    u_assert_mem_eq(&a, &b, sizeof(a));

    btc_rnd_set_mapper(failing);
    const btc_error err = btc_hdnode_generate(&a);
    btc_rnd_set_mapper_default();
    u_assert_int_eq(err, BTC_ERR_RANDOM);
    u_assert_mem_eq(&a, &zero, sizeof(a));
    u_assert_int_eq(btc_hdnode_generate(NULL), BTC_ERR_INVALID_ARGUMENT);
}
