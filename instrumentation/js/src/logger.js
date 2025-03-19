module.exports = {
    _log: function (level, msg) {
        send(["LOG", level, msg])
    },
    info: function (msg) {
        this._log("INFO", msg)
    },
    warning: function (msg) {
        this._log("WARNING", msg)
    },
    debug: function (msg) {
        this._log("DEBUG", msg)
    },
    error: function (msg) {
        this._log("ERROR", msg)
    }
}