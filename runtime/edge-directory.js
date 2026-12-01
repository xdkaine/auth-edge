'use strict';
const { privateDirectory } = require('../lib/private-directory.cjs');

exports.edgeDirectoryEntries = privateDirectory(process.env.AUTH_PRIVATE_DIRECTORY_FILE);
