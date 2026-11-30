export 'domain/field_custody_contract.dart';
export 'network/custody_api.dart';
export 'storage/encrypted_evidence_store.dart';

import 'package:flutter/widgets.dart';
import 'package:media_kit/media_kit.dart';

import 'runtime_app_v3.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  MediaKit.ensureInitialized();
  await runUniversalForgeRuntimeV3();
}
