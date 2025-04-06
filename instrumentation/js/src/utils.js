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

function toHexRepr(num) {
  let hexStr = "0x" + Number(num).toString(16);
  if (hexStr.length % 2 !== 0) {
    hexStr = "0x0" + hexStr.slice(2); // Ensure even length after "0x"
  }
  return hexStr;
}

function sortKeysFor(obj) {
  return Object.keys(obj)
    .sort()
    .reduce(function (map, key) {
      map[key] = obj[key];
      return map;
    }, {});
}

function getCodeLocation() {
  const loc = new Error().stack.split("\n");
  loc.splice(1, 1);
  return loc.join("\n").trim();
}

module.exports.sortKeysFor = sortKeysFor;
module.exports.toHexRepr = toHexRepr;
module.exports.raiseError = raiseException;
module.exports.flatMerge = flatMerge;

module.exports.getCodeLocation = getCodeLocation;
