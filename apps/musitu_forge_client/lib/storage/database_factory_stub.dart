import 'package:sembast/sembast.dart';

Future<Database> openForgeDatabase() =>
    Future.error(UnsupportedError('forge_database_platform_not_supported'));
