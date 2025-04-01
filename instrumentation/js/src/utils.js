const logger = require("./logger");

function flatMerge(target, source) {
  if (source == null) return;
  for (let [k, v] of Object.entries(source)) {
    if (target[k] != null) logger.error("Trying to flat unexpected key");
    target[k] = v;
  }
}

function raiseException(error) {
  send(["EXCEPTION", error]);
}

module.exports.raiseError = raiseException;
module.exports.flatMerge = flatMerge;
