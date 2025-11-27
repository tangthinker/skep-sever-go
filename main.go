package main

import (
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/tangthinker/skep-server-go/pkg"
)

type TestConn struct {
	cnt int
}

func (c *TestConn) ReadFunc() (string, error) {
	if c.cnt == 0 {
		c.cnt++
		return "client:start:049145da0465b697d2aa105e2bdde0f9ce02913b193df781f2fdd5ee5b27f67dd3e63246030aebbda305ec25a65698ca2611d403360e97cbef4ee2dd2caf897ce9:1234567890", nil
	} else if c.cnt == 1 {
		c.cnt++
		return "client:ok", nil
	}
	return "", errors.New("read error")
}

func (c *TestConn) WriteFunc(msg string) error {
	fmt.Println("server write message:", msg)
	return nil
}

func (c *TestConn) Close() error {
	fmt.Println("server close connection.")
	return nil
}

// ECDH:
// ecdhPubKey: 049145da0465b697d2aa105e2bdde0f9ce02913b193df781f2fdd5ee5b27f67dd3e63246030aebbda305ec25a65698ca2611d403360e97cbef4ee2dd2caf897ce9
// ecdhPrivKey: 59e68e386e3bffe7dced28881e1e97148603c4c6221b4df6534fe94784dbe3ae

// ECDSA:
// pubKey: 3059301306072a8648ce3d020106082a8648ce3d03010703420004943744c6ea42d349fd701828ce98e41d28a6ce265e5933474ecadb1e7562cb2d14e0e769bfbf15480a212f2fc2dbc3514f72d8ed368105318243ef95045e894a
// privKey: 30770201010420e277bc301a797dfeabc3d00fc963484016831ce0385255a2e030ed32c3e83e82a00a06082a8648ce3d030107a14403420004943744c6ea42d349fd701828ce98e41d28a6ce265e5933474ecadb1e7562cb2d14e0e769bfbf15480a212f2fc2dbc3514f72d8ed368105318243ef95045e894a
func main() {

	conn := &TestConn{}
	skep := pkg.NewSkep(conn, 3*time.Second, []string{"salt1", "salt2", "salt3"}, "30770201010420e277bc301a797dfeabc3d00fc963484016831ce0385255a2e030ed32c3e83e82a00a06082a8648ce3d030107a14403420004943744c6ea42d349fd701828ce98e41d28a6ce265e5933474ecadb1e7562cb2d14e0e769bfbf15480a212f2fc2dbc3514f72d8ed368105318243ef95045e894a")
	sharedKey, err := skep.Handshake()
	if err != nil {
		log.Fatalf("handshake error: %v", err)
	}
	log.Printf("shared key: %s", sharedKey)
}
