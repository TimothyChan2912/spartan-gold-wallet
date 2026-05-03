let crypto = require("crypto");
let hdWallet = require("./hd-wallet.js");

exports.hash = function hash(s, encoding = "hex") {
  return crypto.createHash("sha256").update(s).digest(encoding);
};

exports.generateMnemonic = hdWallet.generateMnemonic;

exports.generateKeypairFromMnemonic = function(mnemonic, index = 0, passphrase = "") {
  return hdWallet.deriveKeyPair(mnemonic, index, passphrase);
};

exports.sign = function(privKey, msg) {
  return hdWallet.sign(privKey, msg);
};

exports.verifySignature = function(pubKey, msg, sig) {
  return hdWallet.verify(pubKey, msg, sig);
};

exports.calcAddress = function(pubKey) {
  return hdWallet.addressFromPublicKey(pubKey);
};

exports.addressMatchesKey = function(addr, pubKey) {
  return addr === exports.calcAddress(pubKey);
};
