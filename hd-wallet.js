"use strict";

let crypto = require("crypto");
let bip39 = require("bip39");
let ecc = require("tiny-secp256k1");
let { BIP32Factory } = require("bip32");
let ECPairFactory = require("ecpair").ECPairFactory;

let bip32 = BIP32Factory(ecc);
let ECPair = ECPairFactory(ecc);

let SPARTAN_DERIVATION_PREFIX = "m/44'/0'/0'/0";

function generateMnemonic(strength = 256) {
  return bip39.generateMnemonic(strength);
}

function validateMnemonic(mnemonic) {
  return bip39.validateMnemonic(mnemonic);
}

function mnemonicToSeed(mnemonic, passphrase = "") {
  if (!validateMnemonic(mnemonic)) {
    throw new Error("Invalid BIP-39 mnemonic.");
  }
  return bip39.mnemonicToSeedSync(mnemonic, passphrase);
}

function deriveNode(mnemonic, index = 0, passphrase = "") {
  let seed = mnemonicToSeed(mnemonic, passphrase);
  let root = bip32.fromSeed(seed);
  return root.derivePath(`${SPARTAN_DERIVATION_PREFIX}/${index}`);
}

function deriveKeyPair(mnemonic, index = 0, passphrase = "") {
  let node = deriveNode(mnemonic, index, passphrase);

  if (!node.privateKey) {
    throw new Error("Derived node does not contain a private key.");
  }

  return {
    private: Buffer.from(node.privateKey).toString("hex"),
    public: Buffer.from(node.publicKey).toString("hex"),
    path: `${SPARTAN_DERIVATION_PREFIX}/${index}`,
  };
}

function addressFromPublicKey(publicKeyHex) {
  return crypto
    .createHash("sha256")
    .update(Buffer.from(publicKeyHex, "hex"))
    .digest("base64");
}

function sign(privateKeyHex, message) {
  let keyPair = ECPair.fromPrivateKey(Buffer.from(privateKeyHex, "hex"));
  let digest = crypto.createHash("sha256").update(String(message)).digest();
  return Buffer.from(keyPair.sign(digest)).toString("hex");
}

function verify(publicKeyHex, message, signatureHex) {
  let digest = crypto.createHash("sha256").update(String(message)).digest();
  return ecc.verify(
    digest,
    Buffer.from(publicKeyHex, "hex"),
    Buffer.from(signatureHex, "hex")
  );
}

module.exports = {
  SPARTAN_DERIVATION_PREFIX,
  generateMnemonic,
  validateMnemonic,
  mnemonicToSeed,
  deriveNode,
  deriveKeyPair,
  addressFromPublicKey,
  sign,
  verify,
};