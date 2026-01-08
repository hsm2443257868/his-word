#include "mainwindow.h"
#include "ui_mainwindow.h"
#include "Net.h"

// 计算 QByteArray 的异或校验
quint8 MainWindow::my_xorChecksum(const QByteArray &data)
{
    quint8 checksum = 0;
    for (char byte : data) {
        checksum ^= static_cast<quint8>(byte);
    }
    return checksum;
}

// UDP广播发送数据
void MainWindow::my_udpBroadcastSendData(QString ip, uint16_t length, uint8_t  cfgAddr, uint8_t cfgCh, QByteArray data)
{
    quint8 Checksum = 0;
    QByteArray udpSendData;

    // F9 9E 数据长度L8bit 数据长度H8bit 地址 通道 数据n Xor校验 9F E9

    udpSendData.append(static_cast<char>(0xF8));
    udpSendData.append(static_cast<char>(0x8E));
    udpSendData.append(static_cast<char>((uint8_t)(length&0xff)));
    udpSendData.append(static_cast<char>((uint8_t)(length>>8)));
    udpSendData.append(static_cast<char>(cfgAddr));
    udpSendData.append(static_cast<char>(cfgCh));
    udpSendData.append(data);
    Checksum = my_xorChecksum(udpSendData);
    udpSendData.append(static_cast<char>(Checksum));
    udpSendData.append(static_cast<char>(0x8F));
    udpSendData.append(static_cast<char>(0xE8));
    // 广播数据发送
    if(!ip.isNull())
        udpServerSocket->writeDatagram(data, QHostAddress(ip), UDP_Client_Port);
    else
        udpServerSocket->writeDatagram(udpSendData, QHostAddress::Broadcast, UDP_Client_Port);

    qDebug()<< "UDP发送ip：" << ip << "UDP发送数据：" << udpSendData;
}
// 扫描主机按钮
void MainWindow::on_scanNetPushButton_clicked()
{
    // Received datagram from "::ffff:192.168.137.1" : 14600 : "\xF8\x8E\x06\x00\x00\x01\xFF\xFF\xFF\xFF\xFF\xFFq\x8F\xE8"
    // F9 9E 数据长度L8bit 数据长度H8bit 地址 通道 数据n Xor校验 9F E9
    uint8_t rawData[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    //reinterpret_cast<const char*>将rawData数组的指针转换为const char*类型
    QByteArray dataArray(reinterpret_cast<const char*>(rawData), sizeof(rawData));
    // 广播数据发送
    my_udpBroadcastSendData(NULL, 0x0006, 0x00, 0x01, dataArray);

    // 列表行计数
//    lineListTableWidgetCount = 1;

    // 保留列数，仅删除所有行数据

    // 1. 禁用界面更新提升性能
//    ui->udpDataTableWidget->blockSignals(true);
//    ui->udpDataTableWidget->setUpdatesEnabled(false);

//    // 若需保留行结构但清空单元格内容（需Qt 5.13+）
//    for (int row = 0; row < ui->udpDataTableWidget->rowCount(); ++row) {  // 遍历每一行
//        for (int col=0; col < ui->udpDataTableWidget->columnCount(); ++col) {// 遍历每行中的每一列
//            // 1. 获取当前单元格的项指针
//            QTableWidgetItem* item = ui->udpDataTableWidget->item(row, col);
//            // 2. 如果项存在（非空指针），则删除以释放内存
//            if (item) delete item;  // 删除旧项释放内存
//            // 3. 将该单元格设置为空指针（彻底清除内容）
//            ui->udpDataTableWidget->setItem(row, col, nullptr); // 置空
//        }
//    }
//     ui->udpDataTableWidget->setRowCount(1); // 显式重置行数（可选，clear()已包含此操作
//    // 4. 恢复界面交互
//    ui->udpDataTableWidget->setUpdatesEnabled(true);
//    ui->udpDataTableWidget->blockSignals(false);

//    lineListTableWidgetCount = 1;
//        ui->udpDataTableWidget->setRowCount(0);
}

// 读取局域网数据
void MainWindow::my_udpReadyRead()
{
    if(udpServerSocket->hasPendingDatagrams() == true)
    {
        // 等待中的数据报的大小
        QByteArray datagram;
        datagram.resize(int(udpServerSocket->pendingDatagramSize()));

        QHostAddress ip;
        quint16 port;
        // 读取数据
        udpServerSocket->readDatagram(datagram.data(), datagram.size(), &ip, &port);

        QString ipV4 = ip.toString();
                ipV4 = ipV4.replace("::ffff:", "");
        // QString::number(port)
        qDebug() << "Received datagram from udpServerSocket" << ipV4 << ":" << port << ":" << datagram;

        //-------------------------------------------------------------
        // 转化十六进制
        QString str1 = datagram.toHex(' ').toUpper();

        QString str2;
        //时间戳
        QDateTime nowtime = QDateTime::currentDateTime();
        str2 = "[" + nowtime.toString("yyyy-MM-dd hh:mm:ss") + "]" + "   " + QString("Receive from IP:%1  Port:%2").arg(ipV4, QString::number(port)) +"\n";

        ui->readNetTextEdit->insertPlainText(str2+str1+"\r\n");
        ui->readNetTextEdit->moveCursor(QTextCursor::End);//将光标移动到文本编辑器中的最后一个位置
       //-------------------------------------------------------------

        // 数据处理
        // F9 9E 数据长度L8bit 数据长度H8bit 地址 通道 数据n Xor校验 9F E9
        // F9 9E 1A 00 00 01 39 39 39 39 39 39 39 39 38 38 38 38 38 38 39 30 00 5D 82 C9 FD 43 C0 A8 89 AE 92 9F E9

        uint8_t heat1 =  datagram.at(0);
        uint8_t heat2 =  datagram.at(1);
        uint16_t len  =  (uint16_t)(datagram.at(3)<<8) + datagram.at(2);
        uint8_t addr  =  datagram.at(4);
        uint8_t ch    =  datagram.at(5);
        uint8_t check = datagram.at(len+6);
        uint8_t tail1 =  datagram.at(len+7);
        uint8_t tail2 =  datagram.at(len+8);
        uint8_t checkxor = my_xorChecksum(datagram.mid(0, len+6));

        //通道00 主机上位机通信
        if(heat1==0xF9 && heat2==0x9E && tail1==0x9F && tail2==0xE9 && checkxor==check)
        {
            switch(addr)
            {
                case 0:
                  if(ch==1)  // 扫描设备
                  {
                      // 读取到酒店ID
                      QByteArray hotelIdValue = datagram.mid(6, 8);
                      // 读取到房号ID
                      QByteArray roomIdValue = datagram.mid(14, 8);
                      // 读取到MAC地址
                      QByteArray MacValue = datagram.mid(22, 6);

                      // 将QByteArray转换为QString，以十六进制形式显示每个字节
                      QString macValueString;
                      for (int i = 0; i < MacValue.size(); ++i) {
                          char byte = MacValue[i];
                          macValueString.append(QString::number(static_cast<unsigned char>(byte), 16).rightJustified(2, '0').toUpper());
                          // 如果不是最后一个字节，则添加空格
                          if (i < MacValue.size() - 1) {
                              macValueString.append(':');
                          }
                      }

//                      qDebug() << "MAC地址:" << macValueString;
                      // 读取到ip地址  从datagram（QByteArray类型）的第28字节开始，截取连续4个字节
                      QByteArray IpValue = datagram.mid(28, 4);


                      QString hex1String;
                      for (char byte : IpValue) {
                          // 将每个字节转换为两位十进制数（0-255范围）
                          // 右对齐填充为2位，不足位用'0'补齐（如5→"05"，255→"255"但会被截断）
                          // 转为大写（实际对数字无影响）
                          hex1String.append(QString::number(static_cast<unsigned char>(byte), 10).rightJustified(2, '0').toUpper());
                          hex1String.append('.');
                      }
//                        qDebug() << "ip地址:" << hex1String;
                      // F9 9E 数据长度L8bit 数据长度H8bit 地址 通道 数据n Xor校验 9F E9
                     uint8_t rawData[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
                     //reinterpret_cast<const char*>将rawData数组的指针转换为const char*类型
                      QByteArray dataArray(reinterpret_cast<const char*>(rawData), sizeof(rawData));
                      // 指定地址数据发送
                      my_udpBroadcastSendData(ipV4, 0x0006, 0x00, 0x02, dataArray);

                      QString lineStr;//文件的每一行的字符串
                      QStringList lineList; //整行字符串，分割处理为单个字符串，存入到表中  // 创建临时字符串列表存储单行数据

                     // lineList.append(QString::number(lineListTableWidgetCount)); //获取字符串，存放到表中
                      lineList.append(hotelIdValue);
                      lineList.append(roomIdValue);
                      lineList.append(macValueString);
                      lineList.append(ipV4);

                      // 获取当前表格行数并插入新行
                      lineListTableWidgetCount = ui->udpDataTableWidget->rowCount();
                      ui->udpDataTableWidget->insertRow(lineListTableWidgetCount);
                      // 将临时列表数据写入表格新行
                      for(int i = 0; i < 4; i++)
                      ui->udpDataTableWidget->setItem(lineListTableWidgetCount,i,new QTableWidgetItem(lineList[i]));

                      lineListTableWidgetCount++;

                      // 写入的表格不可编辑
                      for (int row = 0; row < ui->udpDataTableWidget->rowCount(); ++row) {
                          for (int col = 0; col < ui->udpDataTableWidget->columnCount(); ++col) {
                              QTableWidgetItem *item = ui->udpDataTableWidget->item(row, col);
                              if (item) {
                                  item->setFlags(item->flags() & ~Qt::ItemIsEditable);
                              } else {
                                  // 如果单元格为空，可以在添加内容时直接设置不可编辑属性
//                                  QTableWidgetItem *newItem = new QTableWidgetItem("Default Text");
//                                  newItem->setFlags(newItem->flags() & ~Qt::ItemIsEditable);
//                                  ui->udpDataTableWidget->setItem(row, col, newItem);
                              }
                          }
                      }


                  }
                break;
            }
        }
    }
}

void MainWindow::on_udpDataTableWidget_itemSelectionChanged()
{
    //    QList<QTableWidgetItem*> selectedItems = ui->udpDataTableWidget->selectedItems();

    //    if (!selectedItems.isEmpty()) {
    //        int selectedRow = selectedItems.first()->row();
    //        QColor selectionColor = QColor("lightblue"); // 或者使用你想要的任何颜色

    //        for (int col = 0; col < ui->udpDataTableWidget->columnCount(); ++col) {
    //            QTableWidgetItem* item = ui->udpDataTableWidget->item(selectedRow, col);
    //            if (item) {
    //                QBrush brush(selectionColor);
    //                item->setBackground(brush);
    //            }
    //        }
    //    }

        int currentRow = ui->udpDataTableWidget->currentRow();  // 行索引
        //int currentColumn = ui->udpDataTableWidget->currentColumn();   // 列索引
        //int columnCount = ui->udpDataTableWidget->columnCount();  //所有列


        //if(currentRow > 0)
        {
            // 获取当前选中酒店ID的单元格的 QTableWidgetItem
            QTableWidgetItem* currentItem = ui->udpDataTableWidget->item(currentRow, 0);
            if (currentItem) {
                // 执行一些操作，比如显示当前选中项的信息
                QString itemText = currentItem->text();
                ui->hotelIdLineEdit->setText(itemText);
                ui->testHotelIdLineEdit->setText(itemText);
                qDebug() << "Selected item text:" << itemText;
            }

            // 获取当前选中房号ID的单元格的 QTableWidgetItem
            currentItem = ui->udpDataTableWidget->item(currentRow, 1);
            if (currentItem) {
                // 执行一些操作，比如显示当前选中项的信息
                QString itemText = currentItem->text();
                ui->roomIdLineEdit->setText(itemText);
                ui->testRoomIdLineEdit->setText(itemText);
                qDebug() << "Selected item text:" << itemText;
            }
        }
}



