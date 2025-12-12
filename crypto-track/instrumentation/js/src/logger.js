module.exports = {
  _log: function (level, msg, args) {
    let to_send = msg;
    if (args?.length > 0) {
      const add = args.slice();
      add.unshift(msg);
      to_send = add.join(" ");
    }
    send(["LOG", level, to_send]);
  },
  info: function (msg, ...args) {
    this._log("INFO", msg, args);
  },
  warning: function (msg, ...args) {
    this._log("WARNING", msg, args);
  },
  debug: function (msg, ...args) {
    this._log("DEBUG", msg, args);
  },
  trace: function (msg, ...args) {
    this._log("TRACE", msg, args);
  },
  error: function (msg, ...args) {
    this._log("ERROR", msg, args);
  },
};
