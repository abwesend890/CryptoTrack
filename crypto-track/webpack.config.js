const path = require("path");
const fs = require("fs");
const webpack = require("webpack");

const bridgePath = path.resolve(__dirname, "instrumentation/bridges/java.js");
const bridgeContent = fs.readFileSync(bridgePath, "utf-8");

module.exports = {
  entry: "./instrumentation/js/src/openssl_libcrypto.js",
  output: {
    filename: "./bundled_instrumentation.js",
    path: path.resolve(__dirname, "instrumentation/js/"),
  },
  mode: "production",
  // mode: 'development',
  optimization: {
    minimize: false,
  },
  plugins: [
    new webpack.BannerPlugin({
      banner: bridgeContent,
      raw: true,
      entryOnly: true,
    }),
  ],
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
