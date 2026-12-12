import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:pointycastle/api.dart';

typedef _Init = Int Function(Pointer<Void>, Pointer<Void>, Pointer<Void>,
    Pointer<Uint8>, Pointer<Uint8>);
typedef _Update = Int Function(
    Pointer<Void>, Pointer<Uint8>, Pointer<Int>, Pointer<Uint8>, Int);
typedef _Free = Void Function(Pointer<Void>);

final _OpenSsl? _openssl = _loadOpenSsl();

_OpenSsl? _loadOpenSsl() {
  final env = Platform.environment;
  if (env['INTERNXT_DISABLE_NATIVE_AES'] == '1') return null;
  final override = env['INTERNXT_LIBCRYPTO'];
  final candidates = [
    if (override != null && override.isNotEmpty) override,
    if (Platform.isLinux) ...[
      'libcrypto.so.3',
      '/opt/lib/libcrypto.so.3',
      'libcrypto.so.1.1',
      '/opt/lib/libcrypto.so.1.1',
    ],
  ];
  for (final name in candidates) {
    try {
      return _OpenSsl(DynamicLibrary.open(name));
    } on ArgumentError {
      // The library or a required EVP symbol is unavailable.
    }
  }
  return null;
}

StreamCipher? tryFileCipher(Uint8List key, Uint8List iv) {
  final openssl = _openssl;
  if (openssl == null || key.length != 32 || iv.length != 16) return null;
  final context = openssl.newContext();
  if (context == nullptr) return null;
  final cipher = _OpenSslCtr(openssl, context);
  try {
    cipher.init(true, ParametersWithIV(KeyParameter(key), iv));
    return cipher;
  } on StateError {
    cipher.close();
    return null;
  }
}

void closeFileCipher(StreamCipher cipher) {
  if (cipher is _OpenSslCtr) cipher.close();
}

class _OpenSsl {
  _OpenSsl(DynamicLibrary library)
      : newContext = library.lookupFunction<Pointer<Void> Function(),
            Pointer<Void> Function()>('EVP_CIPHER_CTX_new'),
        cipher = library.lookupFunction<Pointer<Void> Function(),
            Pointer<Void> Function()>('EVP_aes_256_ctr'),
        init = library.lookupFunction<
            _Init,
            int Function(Pointer<Void>, Pointer<Void>, Pointer<Void>,
                Pointer<Uint8>, Pointer<Uint8>)>('EVP_EncryptInit_ex'),
        update = library.lookupFunction<
            _Update,
            int Function(Pointer<Void>, Pointer<Uint8>, Pointer<Int>,
                Pointer<Uint8>, int)>('EVP_EncryptUpdate'),
        freeContext =
            library.lookupFunction<_Free, void Function(Pointer<Void>)>(
                'EVP_CIPHER_CTX_free'),
        finalizer = NativeFinalizer(
            library.lookup<NativeFunction<_Free>>('EVP_CIPHER_CTX_free'));

  final Pointer<Void> Function() newContext;
  final Pointer<Void> Function() cipher;
  final int Function(Pointer<Void>, Pointer<Void>, Pointer<Void>,
      Pointer<Uint8>, Pointer<Uint8>) init;
  final int Function(
      Pointer<Void>, Pointer<Uint8>, Pointer<Int>, Pointer<Uint8>, int) update;
  final void Function(Pointer<Void>) freeContext;
  final NativeFinalizer finalizer;
}

class _OpenSslCtr implements StreamCipher, Finalizable {
  _OpenSslCtr(this._openssl, this._context) {
    _openssl.finalizer.attach(this, _context, detach: this);
  }

  final _OpenSsl _openssl;
  final Pointer<Void> _context;
  final _iv = Uint8List(16);
  bool _closed = false;

  @override
  String get algorithmName => 'AES/CTR';

  void _requireOpen() {
    if (_closed) throw StateError('The AES-CTR cipher is closed');
  }

  @override
  void init(bool forEncryption, CipherParameters? params) {
    _requireOpen();
    if (params is! ParametersWithIV<KeyParameter> ||
        params.parameters!.key.length != 32 ||
        params.iv.length != 16) {
      throw ArgumentError(
          'AES-256-CTR requires a 32-byte key and a 16-byte IV');
    }
    _iv.setAll(0, params.iv);
    final input = calloc<Uint8>(48);
    try {
      input.asTypedList(48)
        ..setAll(0, params.parameters!.key)
        ..setAll(32, _iv);
      if (_openssl.init(
              _context, _openssl.cipher(), nullptr, input, input + 32) !=
          1) {
        throw StateError('OpenSSL could not initialize AES-256-CTR');
      }
    } finally {
      input.asTypedList(48).fillRange(0, 48, 0);
      calloc.free(input);
    }
  }

  @override
  void reset() {
    _requireOpen();
    final iv = calloc<Uint8>(16);
    try {
      iv.asTypedList(16).setAll(0, _iv);
      if (_openssl.init(_context, nullptr, nullptr, nullptr, iv) != 1) {
        throw StateError('OpenSSL could not reset the AES-CTR counter');
      }
    } finally {
      calloc.free(iv);
    }
  }

  @override
  Uint8List process(Uint8List data) {
    final out = Uint8List(data.length);
    processBytes(data, 0, data.length, out, 0);
    return out;
  }

  @override
  int returnByte(int inp) => process(Uint8List(1)..[0] = inp)[0];

  @override
  void processBytes(
      Uint8List inp, int inpOff, int len, Uint8List out, int outOff) {
    _requireOpen();
    RangeError.checkValidRange(inpOff, inpOff + len, inp.length);
    RangeError.checkValidRange(outOff, outOff + len, out.length);
    if (len == 0) return;
    const maxChunk = 1024 * 1024;
    final capacity = len < maxChunk ? len : maxChunk;
    final buffer = calloc<Uint8>(capacity);
    final written = calloc<Int>();
    try {
      final view = buffer.asTypedList(capacity);
      for (var offset = 0; offset < len; offset += capacity) {
        final remaining = len - offset;
        final chunk = remaining < capacity ? remaining : capacity;
        view.setRange(0, chunk, inp, inpOff + offset);
        // EVP supports identical input and output buffers. CTR emits one
        // output byte per input byte and preserves partial-block state.
        if (_openssl.update(_context, buffer, written, buffer, chunk) != 1 ||
            written.value != chunk) {
          close();
          throw StateError('OpenSSL AES-CTR processing failed');
        }
        out.setRange(outOff + offset, outOff + offset + chunk, view);
      }
    } finally {
      calloc.free(written);
      calloc.free(buffer);
    }
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _openssl.finalizer.detach(this);
    _openssl.freeContext(_context);
  }
}
