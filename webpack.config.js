const path = require("path");

module.exports = {
  entry: "./instrumentation/js/src/openssl_libcrypto.js",
  output: {
    filename: "./bundled_instrumentation.js",
    path: path.resolve(__dirname, "instrumentation/js/"),
  },
  mode: "production",
  //mode: 'development', // Ensures Webpack doesn't minify by default
  optimization: {
    minimize: false, // Disables uglification
  },
  module: {
    rules: [
      {
        test: /\.ts$/,
        use: "ts-loader",
        exclude: /node_modules/,
      },
    ],
  },
  resolve: {
    extensions: [".ts", ".js"],
  },
};
