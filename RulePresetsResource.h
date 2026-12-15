#ifndef FIREWALLX_RULE_PRESETS_RESOURCE_H
#define FIREWALLX_RULE_PRESETS_RESOURCE_H

/* Общие строки интерфейса; каталог шаблонов хранится в templates. */
#define IDS_PRESET_OTHER                   2000
#define IDS_TEMPLATE_LOAD_ERROR_FMT        2001



/* Группы интерфейсов; все переводы также в RulePresets.rc. */
#define IDS_INTERFACE_UNKNOWN             2110
#define IDS_INTERFACE_DESC                2111
#define IDS_SETTINGS_TAB_INTERFACES       2112
#define IDS_INTERFACE_INACTIVE            2113
#define IDS_INTERFACE_RULE                2114
#define IDS_INTERFACE_COLUMN              2115
#define IDS_INTERFACE_STATS_FMT           2116
#define IDS_INTERFACE_DELETE_FMT          2117

/* Фильтр интерфейса для остальных групп; переводы в RulePresets.rc. */
#define IDS_COND_INTERFACE                   2120
#define IDS_EXPL_AND_INTERFACE               2121
#define IDS_RULEN_INTERFACE_FMT              2122
#define IDS_INTERFACE_FILTER_TITLE           2123
#define IDS_INTERFACE_FILTER_NOTE            2124
#define IDS_INTERFACE_FILTER_NAME            2125

#define IDS_INTERFACE_FILTER_ACTIVE         2126
#define IDS_INTERFACE_FILTER_UNAVAILABLE    2127
#define IDS_INTERFACE_FILTER_INDEX_FMT      2128
#define IDS_INTERFACE_FILTER_IP_FMT         2129
#define IDS_INTERFACE_FILTER_GATEWAY_FMT    2130
#define IDS_INTERFACE_FILTER_DNS_FMT        2131
#define IDS_INTERFACE_FILTER_EMPTY          2132

/* Фильтр исходных FWP_CONDITION_FLAG_*; переводы в RulePresets.rc. */
#define IDS_COND_WFP_FLAGS                              2140
#define IDS_EXPL_AND_WFP_FLAGS                          2141
#define IDS_RULEN_WFP_FLAGS_FMT                         2142
#define IDS_WFP_FLAGS_TITLE                             2143
#define IDS_WFP_FLAGS_NOTE                              2144
#define IDS_WFP_FLAG_UNKNOWN_FMT                        2145
#define IDS_WFP_FLAGS_NONE                              2146
#define IDS_WFP_FLAG_LABEL_FMT                          2147

#define IDS_WFP_FLAG_IS_LOOPBACK                        2160
#define IDS_WFP_FLAG_IS_IPSEC_SECURED                   2161
#define IDS_WFP_FLAG_IS_WILDCARD_BIND                   2163
#define IDS_WFP_FLAG_IS_RAW_ENDPOINT                    2164
#define IDS_WFP_FLAG_IS_FRAGMENT                        2165
#define IDS_WFP_FLAG_IS_FRAGMENT_GROUP                  2166
#define IDS_WFP_FLAG_IS_IPSEC_NATT_RECLASSIFY           2167
#define IDS_WFP_FLAG_REQUIRES_ALE_CLASSIFY              2168
#define IDS_WFP_FLAG_IS_IMPLICIT_BIND                   2169
#define IDS_WFP_FLAG_IS_REASSEMBLED                     2170
#define IDS_WFP_FLAG_IS_NAME_APP_SPECIFIED              2171
#define IDS_WFP_FLAG_IS_PROMISCUOUS                     2172
#define IDS_WFP_FLAG_IS_AUTH_FW                         2173
#define IDS_WFP_FLAG_IS_RECLASSIFY                      2174
#define IDS_WFP_FLAG_IS_OUTBOUND_PASS_THRU              2175
#define IDS_WFP_FLAG_IS_INBOUND_PASS_THRU               2176
#define IDS_WFP_FLAG_IS_CONNECTION_REDIRECTED           2177
#define IDS_WFP_FLAG_IS_PROXY_CONNECTION                2178
#define IDS_WFP_FLAG_IS_APPCONTAINER_LOOPBACK           2179
#define IDS_WFP_FLAG_IS_NON_APPCONTAINER_LOOPBACK       2180
#define IDS_WFP_FLAG_IS_RESERVED                        2181
#define IDS_WFP_FLAG_IS_HONORING_POLICY_AUTHORIZE       2182

#define IDS_APP_INTERFACE_LABEL                     2183
#define IDS_APP_INTERFACE_DEFAULT                   2184
#define IDS_APP_INTERFACE_OFFLINE_FMT               2185
#define IDS_APP_INTERFACE_UNAVAILABLE               2186
#define IDS_INTERFACE_EXCLUDE_TRANSIT                2187
#define IDS_INTERFACE_EXCLUDE_SAVE_ERROR             2188
#define IDS_INTERFACE_EXCLUDE_APPLY_ERROR            2189
#define IDS_APP_INTERFACE_BLOCK_OTHERS               2190
#define IDS_APP_INTERFACE_OTHER_BLOCKED              2191
#define IDS_INTERFACE_REVERSE_TRAFFIC                2192

/* Чёрный список доменов; все переводы в RulePresets.rc. */
#define IDS_SETTINGS_TAB_BLACKLIST             2340
#define IDS_BLACKLIST_ENABLE                   2341
#define IDS_BLACKLIST_NOTE                     2342
#define IDS_BLACKLIST_FILE_FMT                 2343
#define IDS_BLACKLIST_SAVE                     2344
#define IDS_BLACKLIST_RELOAD                   2345
#define IDS_BLACKLIST_READ_ERROR               2346
#define IDS_BLACKLIST_SAVE_ERROR               2347
#define IDS_BLACKLIST_INVALID_LINE             2348
#define IDS_BLACKLIST_SETTING_ERROR            2349

/* Адресные условия GeoIP; все переводы в RulePresets.rc. */
#define IDS_GEOIP_COUNTRY_MODE_FMT             2350
#define IDS_GEOIP_ASN_MODE_FMT                 2351
#define IDS_GEOIP_COUNTRY_VALUE_FMT            2352
#define IDS_GEOIP_ASN_VALUE_FMT                2353
#define IDS_GEOIP_COUNTRY_NOTE                 2354
#define IDS_GEOIP_ASN_NOTE                     2355
#define IDS_GEOIP_MISSING_FMT                  2356
#define IDS_GEOIP_INVALID_COUNTRY              2357
#define IDS_GEOIP_INVALID_ASN                  2358

/* Импорт IP-адресов и подсетей; все переводы в RulePresets.rc. */
#define IDS_RDA_IMPORT_FILE                    2360
#define IDS_RDA_IMPORT_TITLE                   2361
#define IDS_RDA_IMPORT_FILTER                  2362
#define IDS_RDA_IMPORT_ERROR                   2363
#define IDS_RDA_IMPORT_EMPTY                   2364

/* Чёрный список IP; все переводы в RulePresets.rc. */
#define IDS_SETTINGS_TAB_IP_BLACKLIST          2370
#define IDS_IP_BLACKLIST_ENABLE                2371
#define IDS_IP_BLACKLIST_NOTE                  2372
#define IDS_IP_BLACKLIST_READ_ERROR            2373
#define IDS_IP_BLACKLIST_SAVE_ERROR            2374

/* Разбор списка служб; все переводы в RulePresets.rc. */
#define IDS_RDS_ERR_EMPTY_LIST                      2440

/* Встроенный редактор шаблонов; переводы в RulePresets.rc. */
#define IDS_TEMPLATE_MANAGER                        2450
#define IDS_TEMPLATE_FROM_RULES                     2451
#define IDS_TEMPLATE_RULES                          2452
#define IDS_TEMPLATE_SAVE                           2453
#define IDS_TEMPLATE_DISCOVERY                      2454
#define IDS_TEMPLATE_TRANSLATIONS                   2455
#define IDS_TEMPLATE_ADVANCED                       2456
#define IDS_TEMPLATE_FILE                           2457
#define IDS_TEMPLATE_FOLDER                         2458
#define IDS_TEMPLATE_PATHS                          2459
#define IDS_TEMPLATE_KEY                            2460
#define IDS_TEMPLATE_VALUE                          2461
#define IDS_TEMPLATE_NEW_TITLE                      2462
#define IDS_TEMPLATE_SYSTEM_DRIVE                   2463
#define IDS_TEMPLATE_FIXED_DRIVES                   2464
#define IDS_TEMPLATE_DRIVE_LETTERS                  2465
#define IDS_TEMPLATE_REQUIRE_DLL                    2466
#define IDS_TEMPLATE_AUTO_UNSIGNED                  2467
#define IDS_TEMPLATE_BIND_SERVICES                  2468
#define IDS_TEMPLATE_FIELDS                         2469
#define IDS_TEMPLATE_ADVANCED_FIELDS                2470
#define IDS_TEMPLATE_HOSTS                          2471
#define IDS_TEMPLATE_ROOTS                          2472
#define IDS_TEMPLATE_RULE_NOTE                      2473
#define IDS_TEMPLATE_EDITOR_NOTE                    2474
#define IDS_TEMPLATE_MANAGER_NOTE                   2475
#define IDS_TEMPLATE_DISCOVERY_NOTE                 2476
#define IDS_TEMPLATE_PATH_NOTE                      2477
#define IDS_TEMPLATE_TRANSLATIONS_NOTE              2478
#define IDS_TEMPLATE_ADVANCED_NOTE                  2479
#define IDS_TEMPLATE_CONFLICT                       2480
#define IDS_TEMPLATE_DISCARD                        2481
#define IDS_TEMPLATE_INVALID                        2482
#define IDS_TEMPLATE_SUMMARY                        2483
#define IDS_TEMPLATE_ERROR_FMT                      2484
#define IDS_TEMPLATE_RULE_FORMAT                    2485
#define IDS_TEMPLATE_SERVICE_RULE_FORMAT            2486
#define IDS_TEMPLATE_DELETE_CONFIRM_FMT             2487
#define IDS_TEMPLATE_UNBIND_SERVICES                2488

/* Название страны: база + (первая буква - 'A') * 26 + вторая буква - 'A'. */
#define IDS_GEOIP_COUNTRY_BASE                 3000

#endif
