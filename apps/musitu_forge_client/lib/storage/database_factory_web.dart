import 'package:sembast/sembast.dart';
import 'package:sembast_web/sembast_web.dart';

Future<Database> openForgeDatabase() =>
    databaseFactoryWeb.openDatabase('musitu_forge_evidence_v1');
