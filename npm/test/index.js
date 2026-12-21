// Node resolves the directory in `node --test npm/test/` as a module.
// Keep the fake release and proxy helpers out of the test list.
"use strict";

require("./proxy.test.js");
require("./launcher.test.js");
