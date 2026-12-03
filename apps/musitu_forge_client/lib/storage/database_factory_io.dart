import 'dart:io';

import 'package:path_provider/path_provider.dart';
import 'package:sembast/sembast.dart';
import 'package:sembast/sembast_io.dart';

Future<Database> openForgeDatabase() async {
  final root = await getApplicationSupportDirectory();
  final dir = Directory('${root.path}${Platform.pathSeparator}musitu_forge');
  await dir.create(recursive: true);
  final path = '${dir.path}${Platform.pathSeparator}evidence_v1.db';
  return databaseFactoryIo.openDatabase(path);
}
