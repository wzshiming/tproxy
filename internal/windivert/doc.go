// Package windivert binds the part of the WinDivert API that the redirection
// needs. The library is loaded lazily so the command still runs on a machine
// where it is not installed, for example to remove the rules of an earlier run.
//
// https://reqrypt.org/windivert-doc.html
package windivert
