import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'file_cipher_stub.dart' if (dart.library.ffi) 'file_cipher_native.dart'
    as native;

/// Creates a file-payload cipher with the original Dart implementation available
/// on every platform, including browsers and hosts without OpenSSL.
StreamCipher openFileCipher(
  Uint8List key,
  Uint8List iv, {
  bool allowNative = true,
}) {
  if (allowNative) {
    final accelerated = native.tryFileCipher(key, iv);
    if (accelerated != null) return accelerated;
  }
  return CTRStreamCipher(AESEngine())
    ..init(true, ParametersWithIV(KeyParameter(key), iv));
}

Uint8List processFileCipher(Uint8List data, Uint8List key, Uint8List iv) {
  final cipher = openFileCipher(key, iv);
  try {
    return cipher.process(data);
  } finally {
    closeFileCipher(cipher);
  }
}

/// Releases the native context when a transfer finishes.
void closeFileCipher(StreamCipher cipher) => native.closeFileCipher(cipher);
