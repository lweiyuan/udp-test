#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <getopt.h>
#define UDP_CORK 1           /* Never send partially complete segments.  */
#define UDP_ENCAP 100        /* Set the socket to accept \
                        encapsulated packets.  */
#define UDP_NO_CHECK6_TX 101 /* Disable sending checksum for UDP \
                over IPv6.  */
#define UDP_NO_CHECK6_RX 102 /* Disable accepting checksum for UDP \
                over IPv6.  */
#define UDP_SEGMENT 103      /* Set GSO segmentation size.  */
#define UDP_GRO 104          /* This socket can receive UDP GRO packets.  */

/* UDP encapsulation types */
#define UDP_ENCAP_ESPINUDP_NON_IKE 1 /* draft-ietf-ipsec-nat-t-ike-00/01 */
#define UDP_ENCAP_ESPINUDP 2         /* draft-ietf-ipsec-udp-encaps-06 */
#define UDP_ENCAP_L2TPINUDP 3        /* rfc2661 */
#define UDP_ENCAP_GTP0 4             /* GSM TS 09.60 */
#define UDP_ENCAP_GTP1U 5            /* 3GPP TS 29.060 */

#define SOL_UDP 17 /* sockopt level for UDP */
#define SIZE 1024 * 2
char buf[SIZE];
struct option longopts[] = {
    {"help", no_argument, NULL, 'h'},
    {"ipproto", required_argument, NULL, 't'},
    {"ipaddress", required_argument, NULL, 'i'},
    {"port", required_argument, NULL, 'p'},
    {"gso_size", required_argument, NULL, 'g'},
    {"packet_num", required_argument, NULL, 'n'},
    {"size", required_argument, NULL, 's'},
    {"source_address", optional_argument, NULL, 'a'},
    {"timeout", required_argument, NULL, 'o'},
    {0, 0, 0, 0},

};
static void exit_bad_args(void)
{
    fprintf(stderr,
            "sendto: bad command line argument(s)\n"
            "For more information run send -h\n");
    exit(1);
}
static void help_usage(void)
{

    printf("*********************\n");

    printf("\t: -t , --ipproto ip protocol ipv4 or ipv6\n");
    printf("\t: -i , --ipaddress remote ip_addr or ipv6_addr\n");
    printf("\t: -p , --port udp_port\n");
    printf("\t: -g , --gso_size gso size[less mtu]\n");
    printf("\t: -n , --packet_num send packet num\n");
    printf("\t: -s , --size single send packet【unit is 1k】\n");
    printf("\t: -l , --local_address if proto is ipv6 you can set source ip_addr\n");
    printf("\t: -o , --timeout set timeout\n");
}
static int check_address(const char *ip_address)
{
    struct addrinfo hints, *res;
    int err;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;    /* Allow IPv4 or IPv6 */
    hints.ai_socktype = SOCK_DGRAM; /* Datagram socket */
    err = getaddrinfo(ip_address, NULL, &hints, &res);
    if (err != 0)
    {
        fprintf(stderr, "getaddrinfo error: %s\n", gai_strerror(err));
        return -1;
    }
    if (res->ai_family == AF_INET)
    { /* check it is IPv4 */
        return 1;
        printf("IPv4\n");
    }
    else if (res->ai_family == AF_INET6)
    { /* check it is IPv6 */
        return 2;
    }
    else
    {
        perror("Address is of unknown type\n");
        return -1;
    }
    freeaddrinfo(res); /* No longer needed */
}

int main(int argc, char **argp)
{
    int i,
        port,
        gso_size = 0,
        packet_num = 0,
        size = 0,
        ip_check = 0,
        socket_proto = 0,
        fd = 0,
        timeout = 0,
        elapsed_seconds = 0; // 记录经过的秒数
    int opt;
    char *dst_address = NULL;
    time_t start_time, current_time;

    start_time = time(NULL); // 获取当前时间
    char *source_address = NULL;

    // if (argc > 7)
    // {
    // //    exit_bad_args();
    //     fprintf(stderr,"*********************\n"
    //     "usage\t: -i <dst_ip> -p <port> -g <gso_size> -n <count> -s <size> -a <sour_ip>【可选】\n"
    //     "example\t: -i 127.0.0.1 -p 8080 -g 1024 -n 100 -s 1024\n"
    //     "ip_address:remote ip_addr\nport: udp_port\ngso_size:gso size[less mtu]\npacket:send packet num\n"
    //     "size: single send packet【unit is 1k】\n"
    //     "*********************\n");
    //     /* code */
    //     exit(-1);
    // }
    // argp++;
    // argc--;
    while ((opt = getopt_long(argc, argp, "ht:i:p:g:n:s:l:o:", longopts, NULL)) != -1)
    {
        switch (opt)
        {
        case 'h':
            // 帮助文档
            help_usage();
            exit(0);
            break;
        case 't':
            if (strcmp(optarg, "ipv4") == 0)
            {
                socket_proto = PF_INET;
            }
            else if (strcmp(optarg, "ipv6") == 0)
            {
                socket_proto = PF_INET6;
            }
            else
            {
                exit_bad_args();
            }
            printf("socket_proto:%d\n", socket_proto);
            break;
        case 'i':
            dst_address = optarg;
            printf("dst_address:%s\n", dst_address);
            break;
        case 'p':
            port = atoi(optarg);
            printf("port:%d\n", port);
            break;
        case 'g':
            gso_size = atoi(optarg);
            printf("gso_size:%d\n", gso_size);
            break;
        case 'n':
            packet_num = atoi(optarg);
            printf("packet_num:%d\n", packet_num);
            break;
        case 's':
            size = atoi(optarg) * 1024;
            printf("size:%d\n", size);
            break;
        case 'l':
            if (optarg)
            {
                printf("source_address:%s\n", optarg);
                source_address = optarg;
            }
            break;
        case 'o':
            if (optarg)
            {
                printf("timeout:%s\n", optarg);
                timeout = atoi(optarg);
            }
            break;
        case 0:
            help_usage();
            exit(0);
        default:
            exit_bad_args();
        }
    }

    if (port < 0 || port > 10000)
    {
        perror("port error, please input 0~65535\n");
        exit(-1);
    }
    // ip_check = check_address(argp[0]);
    ip_check = check_address(dst_address);
    fd = socket(socket_proto, SOCK_DGRAM, SOL_UDP);
    switch (ip_check)
    {
    case 1:
        /* code */

        if (fd == -1)
        {
            perror("socket");
            exit(-1);
        }
        // 服务器的地址信息
        struct sockaddr_in saddr;
        saddr.sin_family = AF_INET;
        saddr.sin_port = htons(port);
        saddr.sin_addr.s_addr = inet_addr(dst_address);
        // printf("saddr.sin_addr.s_addr:%d\n",saddr.sin_addr.s_addr);
        // printf("saddr.sin_port:%d\n",saddr.sin_port);
        // printf("saddr.sin_family:%d\n",saddr.sin_family);
        // 2.设置socket选项

        // int gso_size = gso_size;
        setsockopt(fd, SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size));
        int int_ipv4_num = 1;
        // 3.通信
        if (timeout > 0)
        {
            while (1)
            {
                current_time = time(NULL);
                elapsed_seconds = (int)(current_time - start_time);
                if (elapsed_seconds < timeout)
                {
                    char buf[size];
                    ++int_ipv4_num;
                    memset(buf, 0xab, size);
                    int ret = sendto(fd, buf, size, 0, (struct sockaddr *)&saddr, sizeof(saddr));
                    int ipv4_count = int_ipv4_num - 1;
                    printf("send cnt %d ret %d\n", ret);
                }
                else
                {
                    break;
                }
            }
            close(fd);
        }
        else
        {
            while (1)
            {
                // 发送数据
                char buf[size];
                ++int_ipv4_num;
                memset(buf, 0xab, size);
                //     memset((buf+(size/5)), 0x22, (size/5));
                //    memset((buf+2*(size/5)), 0x33, (size/5));
                //    memset((buf+3*(size/5)), 0x44, (size/5));
                int ret = sendto(fd, buf, size, 0, (struct sockaddr *)&saddr, sizeof(saddr));
                int ipv4_count = int_ipv4_num - 1;
                printf("send cnt %d ret %d\n", ipv4_count, ret);
                sleep(5);
                if (int_ipv4_num > packet_num)
                {
                    break;
                }
                else
                {
                    continue;
                }
            }
            close(fd);
        }
        break;
    case 2:
        struct sockaddr_in6 daddr6;
        struct sockaddr_in6 saddr6;
        // fd = socket(PF_INET6, SOCK_DGRAM, SOL_UDP);
        if (fd == -1)
        {
            perror("socket error");
            exit(-1);
        }
        daddr6.sin6_family = AF_INET6;
        daddr6.sin6_port = htons(port);
        if (inet_pton(AF_INET6, dst_address, &daddr6.sin6_addr) != 1)
        {
            perror("dst addr inet_pton error");
            exit(-1);
        }
        if (inet_pton(AF_INET6, source_address, &saddr6.sin6_addr) != 1)
        {
            perror(" source addr inet_pton error");
            exit(-1);
        }
        // 2.设置socket选项
        setsockopt(fd, SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size));
        int ipv6_num = 1;
        // 3.通信
        if (timeout > 0)
        {
            while (1)
            {
                current_time = time(NULL);
                elapsed_seconds = (int)(current_time - start_time);
                if (elapsed_seconds <= timeout)
                {
                    char ipv6_buf[size];
                    ++ipv6_num;
                    memset(ipv6_buf, 0x1, size);
                    int ret = sendto(fd, ipv6_buf, size, 0, (struct sockaddr *)&daddr6, sizeof(daddr6));
                    int count = ipv6_num - 1;
                    printf("send cnt %d ret %d\n", count, ret);
                }
                else
                {
                    break;
                }
            }
            close(fd);
        }
        else
        {
            while (1)
            {
                // 发送数据
                char ipv6_buf[size];
                ++ipv6_num;
                memset(ipv6_buf, 0x1, size);
                //     memset((buf+(size/5)), 0x22, (size/5));
                //    memset((buf+2*(size/5)), 0x33, (size/5));
                //    memset((buf+3*(size/5)), 0x44, (size/5));
                int ret = sendto(fd, ipv6_buf, size, 0, (struct sockaddr *)&daddr6, sizeof(daddr6));
                int count = ipv6_num - 1;
                printf("send cnt %d ret %d\n", count, ret);
                sleep(5);
                if (ipv6_num > packet_num)
                {
                    break;
                }
                else
                {
                    continue;
                }
            }
            close(fd);
        }

        break;
    default:
        perror("ip address error");
        break;
    }

    // 1.创建一个通信的socket
    // int fd = socket(PF_INET, SOCK_DGRAM, SOL_UDP);
    // if(fd == -1) {
    //     perror("socket");
    //     exit(-1);
    // }
    // // 服务器的地址信息
    // struct sockaddr_in saddr;
    // saddr.sin_family = AF_INET;
    // saddr.sin_port = htons(port);
    // saddr.sin_addr.s_addr = inet_addr(argp[0]);
    // printf("saddr.sin_addr.s_addr:%d\n",saddr.sin_addr.s_addr);
    // printf("saddr.sin_port:%d\n",saddr.sin_port);
    // printf("saddr.sin_family:%d\n",saddr.sin_family);
    // 2.设置socket选项

    // int gso_size = gso_size;
    // setsockopt(fd, SOL_UDP, UDP_SEGMENT, &gso_size, sizeof(gso_size));

    close(fd);
    return 0;
}
