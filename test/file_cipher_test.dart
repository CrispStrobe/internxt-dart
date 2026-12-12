import 'dart:typed_data';

import 'package:hex/hex.dart';
import 'package:internxt_client/src/file_cipher.dart';
import 'package:test/test.dart';

Uint8List bytes(String hex) => Uint8List.fromList(HEX.decode(hex));

void main() {
  // NIST SP 800-38A F.5.5.
  final key = bytes('603deb1015ca71be2b73aef0857d7781'
      '1f352c073b6108d72d9810a30914dff4');
  final iv = bytes('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff');
  final plaintext = bytes('6bc1bee22e409f96e93d7e117393172a'
      'ae2d8a571e03ac9c9eb76fac45af8e51'
      '30c81c46a35ce411e5fbc1191a0a52ef'
      'f69f2445df4f9b17ad2b417be66c3710');
  final ciphertext = bytes('601ec313775789a5b7a7f504bbf3d228'
      'f443e3ca4d62b59aca84e990cacaf5c5'
      '2b0930daa23de94ce87017ba2d84988d'
      'dfc9c58db67aada613c2dd08457941a6');

  for (final allowNative in [false, true]) {
    test('AES-CTR preserves vectors across chunk boundaries ($allowNative)',
        () {
      final cipher = openFileCipher(key, iv, allowNative: allowNative);
      try {
        expect(cipher.process(plaintext), ciphertext);
        cipher.reset();
        final result = <int>[
          cipher.returnByte(ciphertext[0]),
          ...cipher.process(Uint8List(0)),
          ...cipher.process(ciphertext.sublist(1, 15)),
          ...cipher.process(ciphertext.sublist(15, 33)),
          ...cipher.process(ciphertext.sublist(33)),
        ];
        expect(result, plaintext);

        cipher.reset();
        final inPlace = Uint8List.fromList(plaintext);
        cipher.processBytes(inPlace, 0, inPlace.length, inPlace, 0);
        expect(inPlace, ciphertext);
      } finally {
        closeFileCipher(cipher);
      }
    });
  }
}
