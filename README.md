# 本文对foodpanda的逆向过程进行记录


## 抓包
我使用的是shadowrocket进行抓包，没有的就自己下载下或者绕过下ssl
![SSL](./img/1.png)
![抓包](./img/2.png)
这个就是我们要分析的算法

## MachO-View分析主程序头文件
![MachO-View](./img/3.png)
注意 libobjcA和 libobjcB的这个两个要考

## 我们观察到 r-sig的生成最后是调用了base64编码
![Base64](./img/4.png)
那我们用 Frida-TRace base64 之前的堆栈
```
[HTTP-HEADER] R-Sig = l174cSnIJIBx9fhY3DBUTJ8+DIusP261K/VB9m+SNZU=
0x1c0d75610 Foundation!closure #1 in URLRequest.setValue(_:forHTTPHeaderField:)
0x1c0d73b94 Foundation!specialized URLRequest._applyMutation<A>(_:)
0x10458aa14 ApiClient!0x36a14 (0x36a14)
0x104580f4c ApiClient!0x2cf4c (0x2cf4c)
0x10457cfac ApiClient!0x28fac (0x28fac)
0x1cfe2b640 libswift_Concurrency.dylib!swift::runJobInEstablishedExecutorContext(swift::Job*)
```
IDA分析
![IDA](./img/5.png)
发现这个算法可能是 hmac-md5或者是sha1
继续hook得到 hmacMd5得到
```
    $s11CryptoSwift4HKDFV8password4salt4info9keyLength7variantACSays5UInt8VG_AKSgALSiSgAA4HMACC7VariantOtKcfC @ 0x105f80bc0
    $s11CryptoSwift4HMACC12authenticateySays5UInt8VGAGKF @ 0x105f812c0
    $s11CryptoSwift4HMACC3key7variantACSS_AC7VariantOtKcfC @ 0x105f88a3c
    $s11CryptoSwift4HMACC3key7variantACSays5UInt8VG_AC7VariantOtcfC @ 0x105f81274
    $s11CryptoSwift4HMACC3key7variantACSays5UInt8VG_AC7VariantOtcfCTj @ 0x105f820fc
    $s11CryptoSwift4HMACC3key7variantACSays5UInt8VG_AC7VariantOtcfCTq @ 0x105fa73dc
    $s11CryptoSwift4HMACC3key7variantACSays5UInt8VG_AC7VariantOtcfc @ 0x105f81bcc
    $s11CryptoSwift4HMACC5ErrorO012authenticateD0yA2EmFWC @ 0x105fa44e8
    $s11CryptoSwift4HMACC5ErrorO12invalidInputyA2EmFWC @ 0x105fa44ec
    $s11CryptoSwift4HMACC5ErrorO2eeoiySbAE_AEtFZ @ 0x105f7e44c
    $s11CryptoSwift4HMACC5ErrorO4hash4intoys6HasherVz_tF @ 0x105f7e464
    $s11CryptoSwift4HMACC5ErrorO9hashValueSivg @ 0x105f7e4a0
    $s11CryptoSwift4HMACC5ErrorO9hashValueSivpMV @ 0x105fa44a8
    $s11CryptoSwift4HMACC5ErrorOMa @ 0x105f82104
    $s11CryptoSwift4HMACC5ErrorOMn @ 0x105fa73e4
    $s11CryptoSwift4HMACC5ErrorON @ 0x105fb0ef0
    $s11CryptoSwift4HMACC5ErrorOSHAAMc @ 0x105fa43b0
    $s11CryptoSwift4HMACC5ErrorOSQAAMc @ 0x105fa4388
    $s11CryptoSwift4HMACC5ErrorOsAdAMc @ 0x105fa43f0
    $s11CryptoSwift4HMACC7VariantO2eeoiySbAE_AEtFZ @ 0x105f81bb8
    $s11CryptoSwift4HMACC7VariantO3md5yA2EmFWC @ 0x105fa4508
    $s11CryptoSwift4HMACC7VariantO4hash4intoys6HasherVz_tF @ 0x105f7e464
    $s11CryptoSwift4HMACC7VariantO4sha1yA2EmFWC @ 0x105fa44f8
    $s11CryptoSwift4HMACC7VariantO6sha256yA2EmFWC @ 0x105fa44fc
    $s11CryptoSwift4HMACC7VariantO6sha384yA2EmFWC @ 0x105fa4500
    $s11CryptoSwift4HMACC7VariantO6sha512yA2EmFWC @ 0x105fa4504
    $s11CryptoSwift4HMACC7VariantO9hashValueSivg @ 0x105f7e4a0
    $s11CryptoSwift4HMACC7VariantO9hashValueSivpMV @ 0x105fa44a8
    $s11CryptoSwift4HMACC7VariantOMa @ 0x105f8225c
    $s11CryptoSwift4HMACC7VariantOMn @ 0x105fa7400
    $s11CryptoSwift4HMACC7VariantON @ 0x105fb0f80
    $s11CryptoSwift4HMACC7VariantOSHAAMc @ 0x105fa4458
    $s11CryptoSwift4HMACC7VariantOSQAAMc @ 0x105fa4430
    $s11CryptoSwift4HMACCAA13AuthenticatorAAMc @ 0x105fa4498
    $s11CryptoSwift4HMACCAA13AuthenticatorAAWP @ 0x105fb0e60
    $s11CryptoSwift4HMACCMa @ 0x105f820d0
    $s11CryptoSwift4HMACCMm @ 0x105fbb9a8
    $s11CryptoSwift4HMACCMn @ 0x105fa73a8
    $s11CryptoSwift4HMACCMo @ 0x105fa44d0
    $s11CryptoSwift4HMACCMu @ 0x105f820f0
    $s11CryptoSwift4HMACCN @ 0x105fbb9e8
    $s11CryptoSwift4HMACCfD @ 0x105f82004
    $s11CryptoSwift4HMACCfd @ 0x105f81fe8
    $s11CryptoSwift5PKCS5O6PBKDF2V8password4salt10iterations9keyLength7variantAESays5UInt8VG_AMS2iSgAA4HMACC7VariantOtKcfC @ 0x105f9a8c8
```
发现这个是 CryptoSwift 库的 HMAC 算法
hook的结果如图所示

![hmacMd5](./img/6.png)
发现hook CryptoSwift没有得到关键的 key和入参

## 关键转向

Hook 系统底层的 `CCHmac`、`cchmac_init`、`cchmac_update`、`cchmac_final`。

```
[CK ccdigest_update] len=10162 caller=CryptoKit+0x9c84
10e39f000  7c 68 74 74 70 73 3a 2f 2f 73 67 2e 66 64 2d 61  |https://sg.fd-a
10e39f010  70 69 2e 63 6f 6d 2f 67 72 61 70 68 71 6c 3f 71  pi.com/graphql?q
10e39f020  75 65 72 79 3d 48 6f 6d 65 46 65 65 64 5f 5f 32  uery=HomeFeed__2
10e39f030  36 31 31 30 30 31 38 34 7c 7c 33 36 38 34 35 38  61100184||368458
10e39f040  32 32 31 34 7c 32 30 32 36 2d 30 33 2d 32 38 54  2214|2026-03-28T
10e39f050  31 31 3a 33 38 3a 31 33 2b 30 38 3a 30 30 7c 32  11:38:13+08:00|2
10e39f060  36 2e 31 31 2e 30 7c 5f 32 36 31 31 30 30 31 38  6.11.0|_26110018
10e39f070  34 7c 32 30 32 36 2d 30 33 2d 32 38 54 31 31 3a  4|2026-03-28T11:
10e39f080  33 38 3a 31 33 2b 30 38 3a 30 30 7c 32 36 2e 31  38:13+08:00|26.1
10e39f090  31 2e 30 7c 7b 22 6f 70 65 72 61 74 69 6f 6e 4e  1.0|{"operationN
10e39f0a0  61 6d 65 22 3a 22 48 6f 6d 65 46 65 65 64 22 2c  ame":"HomeFeed",
10e39f0b0  22 65 78 74 65 6e 73 69 6f 6e 73 22 3a 7b 22 63  "extensions":{"c
10e39f0c0  6c 69 65 6e 74 4c 69 62 72 61 72 79 22 3a 7b 22  lientLibrary":{"
10e39f0d0  6e 61 6d 65 22 3a 22 61 70 6f 6c 6c 6f 2d 69 6f  name":"apollo-io
10e39f0e0  73 22 2c 22 76 65 72 73 69 6f 6e 22 3a 22 31 2e  s","version":"1.
10e39f0f0  32 35 2e 33 22 7d 7d 2c 22 71 75 65 72 79 22 3a  25.3"}},"query":
```
这个是入参

```
  STR: _2026-03-28T11:38:06+08:00|26.11.0_261100184|^U_!#0nDLJYQ)Sj7qDSWjSq*SKXuO#xz|261100184||397069647|2026-03-28T11:38:06+08:00|26.11.0||397069647_|{"variables":{"includeMetadata":true,"homeParams":{"featureFlags":[],"customerType":"B2C","locale":"zh_SG","expeditionType":"DELIVERY","longitude":103.84999999999999,"latitude":1.3400000000000001,"vendorFilters":{"budgets":[],"cuisineIds":["108"],"foodCharacteristicIds":[]},"languageId":3},"isPickup":false,"mfoFederationEnabled":true},"query":"query Hom
```
其中的^U_!#0nDLJYQ)Sj7qDSWjSq*SKXuO#xz是key 

### 最终

R-Sig = Base64(HMAC-SHA256(key, STS))
