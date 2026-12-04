//
//  CryptoFrameworkTest.swift
//  passKitTests
//
//  Created by Danny Moesch on 22.08.19.
//  Copyright © 2019 Bob Sun. All rights reserved.
//

import XCTest

@testable import Gopenpgp

// swiftformat:disable:next sortedImports
@testable import passKit

final class CryptoFrameworkTest: XCTestCase {
    private typealias MessageConverter = (CryptoPGPMessage, NSErrorPointer) -> CryptoPGPMessage?

    private let testText = "Hello World!"

    func testArmoredEncryptDecrypt() throws {
        let plainMessage = CryptoNewPlainMessageFromString(testText)
        let messageConverter: MessageConverter = { encryptedMessage, error in
            CryptoNewPGPMessageFromArmored(encryptedMessage.getArmored(error), error)
        }

        try testInternal(plainMessage: plainMessage, messageConverter: messageConverter)
    }

    func testDataBasedEncryptDecrypt() throws {
        let plainMessage = CryptoNewPlainMessage(testText.data(using: .utf8)!.mutable as Data)
        let messageConverter: MessageConverter = { encryptedMessage, _ in
            CryptoNewPGPMessage(encryptedMessage.getBinary()!.mutable as Data)
        }

        try testInternal(plainMessage: plainMessage, messageConverter: messageConverter)
    }

    func testDecryptPostQuantumTestVector() throws {
        var error: NSError?
        let privateKey = try XCTUnwrap(CryptoNewKeyFromArmored(PGP_PQC_TEST_VECTOR_PRIVATE_KEY, &error))
        XCTAssertNil(error)
        let message = try XCTUnwrap(CryptoNewPGPMessageFromArmored(PGP_PQC_TEST_VECTOR_MESSAGE, &error))
        XCTAssertNil(error)
        let keyRing = try XCTUnwrap(CryptoNewKeyRing(privateKey, &error))
        XCTAssertNil(error)

        let decrypted = try keyRing.decrypt(message, verifyKey: nil, verifyTime: 0)
        XCTAssertEqual(decrypted.getString(), "Testing\n")
    }

    func testPostQuantumKeyRejectsWrongPassphrase() throws {
        var error: NSError?
        let privateKey = try XCTUnwrap(CryptoNewKeyFromArmored(ED25519_MLKEM768.privateKey, &error))
        XCTAssertThrowsError(try privateKey.unlock("wrong passphrase".data(using: .utf8)))
    }

    func testRSAEncryptedSessionKeyFromMultiRecipientMessage() throws {
        var error: NSError?
        let message = try XCTUnwrap(CryptoNewPGPMessageFromArmored(PGP_ED25519_RSA2048_MESSAGE, &error))
        let keyPackets = try XCTUnwrap(message.splitMessage().getBinaryKeyPacket())

        let mpi = try XCTUnwrap(RSAEncryptedSessionKey.encryptedMPI(from: keyPackets))
        XCTAssertEqual(mpi.map { String(format: "%02x", /bin/bash) }.joined(), PGP_ED25519_RSA2048_MESSAGE_RSA_MPI)
    }

    func testRSAEncryptedSessionKeyWithoutRSAPacket() throws {
        var error: NSError?
        let publicKey = try XCTUnwrap(CryptoNewKeyFromArmored(ED25519.publicKey, &error))
        let message = try XCTUnwrap(CryptoNewKeyRing(publicKey, &error)?.encrypt(CryptoNewPlainMessageFromString(testText), privateKey: nil))
        let keyPackets = try XCTUnwrap(message.splitMessage().getBinaryKeyPacket())

        XCTAssertNil(RSAEncryptedSessionKey.encryptedMPI(from: keyPackets))
        XCTAssertNil(RSAEncryptedSessionKey.encryptedMPI(from: Data()))
        XCTAssertNil(RSAEncryptedSessionKey.encryptedMPI(from: keyPackets.prefix(20)))
    }

    func testDecryptDataPacketWithSessionKey() throws {
        var error: NSError?
        let privateKey = try XCTUnwrap(CryptoNewKeyFromArmored(RSA2048.privateKey, &error))
        let keyRing = try XCTUnwrap(CryptoNewKeyRing(privateKey.unlock(RSA2048.passphrase.data(using: .utf8)), &error))
        let message = try XCTUnwrap(CryptoNewPGPMessageFromArmored(PGP_ED25519_RSA2048_MESSAGE, &error))
        let splitMessage = try message.splitMessage()

        // This is what decryption with a YubiKey does once the card has deciphered the session key.
        let sessionKey = try keyRing.decryptSessionKey(splitMessage.getBinaryKeyPacket())
        let decrypted = try sessionKey.decrypt(splitMessage.getBinaryDataPacket())
        XCTAssertEqual(decrypted.getString(), testText)
    }

    private func testInternal(plainMessage: CryptoPlainMessage?, messageConverter: MessageConverter) throws {
        try [
            RSA2048,
            RSA2048_SUB,
            RSA3072_NO_PASSPHRASE,
            RSA4096,
            RSA4096_SUB,
            ED25519,
            ED25519_SUB,
            NISTP384,
            ED25519_MLKEM768,
            MLDSA65_MLKEM768,
        ].forEach { testKeyInfo in
            var error: NSError?
            guard let publicKey = CryptoNewKeyFromArmored(testKeyInfo.publicKey, &error),
                  let privateKey = CryptoNewKeyFromArmored(testKeyInfo.privateKey, &error) else {
                XCTFail("Keys cannot be initialized.")
                return
            }
            XCTAssertNil(error)
            XCTAssert(publicKey.getHexKeyID().hasSuffix(testKeyInfo.fingerprint))
            XCTAssertNil(error)

            var isLocked: ObjCBool = false
            try privateKey.isLocked(&isLocked)
            var unlockedKey: CryptoKey!
            if isLocked.boolValue {
                unlockedKey = try privateKey.unlock(testKeyInfo.passphrase.data(using: .utf8))
            } else {
                unlockedKey = privateKey
            }
            let encryptedMessage = try CryptoNewKeyRing(publicKey, &error)?.encrypt(plainMessage, privateKey: nil)
            let decryptedData = try CryptoNewKeyRing(unlockedKey, &error)?.decrypt(messageConverter(encryptedMessage!, &error), verifyKey: nil, verifyTime: 0)
            XCTAssertNil(error)
            XCTAssertEqual(testText, decryptedData!.getString())
        }
    }
}
